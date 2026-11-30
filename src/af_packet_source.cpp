#include "netguard/af_packet_source.hpp"

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

#ifdef __has_include
#if __has_include(<sanitizer/asan_interface.h>)
#include <sanitizer/asan_interface.h>
#endif
#endif
#ifndef ASAN_POISON_MEMORY_REGION
#define ASAN_POISON_MEMORY_REGION(addr, size) ((void)(addr), (void)(size))
#define ASAN_UNPOISON_MEMORY_REGION(addr, size) ((void)(addr), (void)(size))
#endif

namespace netguard {
namespace {

// Kernel structs live in shared memory at arbitrary offsets: copy them out
// with memcpy (always legal) after checking the bytes exist.
template <typename T>
bool load(ByteView v, std::size_t offset, T& out) noexcept {
    if (!v.has(offset, sizeof(T))) return false;
    std::memcpy(&out, v.data() + offset, sizeof(T));  // NOLINT(*-pointer-arithmetic): checked
    return true;
}

std::string errno_text(const std::string& what) {
    return what + ": " + std::strerror(errno);
}

}  // namespace

// ---------------------------------------------------------------- block walker

TPacketV3Block::TPacketV3Block(ByteView block) noexcept : block_(block) {
    tpacket_block_desc desc{};
    if (!load(block_, 0, desc)) {
        corruption_ = "block smaller than its descriptor";
        return;
    }
    num_packets_ = desc.hdr.bh1.num_pkts;
    remaining_ = num_packets_;
    offset_ = desc.hdr.bh1.offset_to_first_pkt;
}

TPacketV3Block::Next TPacketV3Block::corrupt(const char* why) noexcept {
    corruption_ = why;
    remaining_ = 0;
    return Next::Corrupt;
}

TPacketV3Block::Next TPacketV3Block::next(PacketMeta& meta, ByteView& data) noexcept {
    if (corruption_ != nullptr) return Next::Corrupt;
    if (remaining_ == 0) return Next::End;

    tpacket3_hdr hdr{};
    if (!load(block_, offset_, hdr)) return corrupt("packet header outside block");
    const auto bytes = block_.sub(offset_ + hdr.tp_mac, hdr.tp_snaplen);
    if (!bytes) return corrupt("packet data outside block");

    meta = PacketMeta{};
    meta.ts_sec = hdr.tp_sec;
    meta.ts_frac = hdr.tp_nsec / 1000U;  // microseconds, like tcpdump's default
    meta.resolution = TimestampResolution::Micro;
    meta.caplen = hdr.tp_snaplen;
    meta.wire_len = hdr.tp_len;
    meta.checksum_offloaded = (hdr.tp_status & TP_STATUS_CSUMNOTREADY) != 0;
    if ((hdr.tp_status & TP_STATUS_VLAN_VALID) != 0) {
        // VLAN offload: the tag was removed from the bytes and reported here.
        // On the wire the frame carried it, so count its 4 bytes (libpcap
        // re-inserts them by copying; we stay zero-copy and only adjust).
        meta.stripped_vlan = static_cast<std::uint16_t>(hdr.hv1.tp_vlan_tci & 0x0FFFU);
        meta.wire_len += 4;
    }
    data = *bytes;

    --remaining_;
    if (remaining_ != 0) {
        if (hdr.tp_next_offset == 0) return corrupt("zero next-offset before last packet");
        offset_ += hdr.tp_next_offset;
    }
    return Next::Packet;
}

// ---------------------------------------------------------------- socket

std::unique_ptr<AFPacketSource> AFPacketSource::open(const Options& options, std::string& error) {
    std::unique_ptr<AFPacketSource> src(new AFPacketSource());
    src->opt_ = options;

    // Protocol 0 = receive nothing yet. If we asked for ETH_P_ALL here, the
    // ring would start filling with packets from *every* interface before
    // bind() narrows it to ours.
    src->fd_ = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (src->fd_ < 0) {
        error = errno == EPERM ? "socket(AF_PACKET): permission denied - needs CAP_NET_RAW "
                                 "(run with sudo, e.g. sudo ip netns exec fw ...)"
                               : errno_text("socket(AF_PACKET)");
        return nullptr;
    }

    const unsigned ifindex = ::if_nametoindex(options.interface.c_str());
    if (ifindex == 0) {
        error = "no such interface '" + options.interface + "'";
        return nullptr;
    }
    ifreq ifr{};
    // C kernel API: fixed char array + variadic ioctl.
    // NOLINTNEXTLINE(*-array-to-pointer-decay)
    std::strncpy(ifr.ifr_name, options.interface.c_str(), IFNAMSIZ - 1);
    // NOLINTNEXTLINE(*-pro-type-vararg)
    if (::ioctl(src->fd_, SIOCGIFHWADDR, &ifr) < 0) {
        error = errno_text("ioctl(SIOCGIFHWADDR)");
        return nullptr;
    }
    if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER && ifr.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK) {
        error = "'" + options.interface + "' is not an Ethernet interface";
        return nullptr;
    }

    int version = TPACKET_V3;
    if (::setsockopt(src->fd_, SOL_PACKET, PACKET_VERSION, &version, sizeof version) < 0) {
        error = errno_text("setsockopt(PACKET_VERSION, TPACKET_V3)");
        return nullptr;
    }

    tpacket_req3 req{};
    req.tp_block_size = options.block_size;
    req.tp_block_nr = options.block_count;
    req.tp_frame_size = options.frame_size;
    req.tp_frame_nr = (options.block_size / options.frame_size) * options.block_count;
    req.tp_retire_blk_tov = options.block_timeout_ms;
    if (::setsockopt(src->fd_, SOL_PACKET, PACKET_RX_RING, &req, sizeof req) < 0) {
        error = errno_text("setsockopt(PACKET_RX_RING)");
        return nullptr;
    }

    src->ring_size_ = std::size_t{options.block_size} * options.block_count;
    void* map = ::mmap(nullptr, src->ring_size_, PROT_READ | PROT_WRITE, MAP_SHARED, src->fd_, 0);
    if (map == MAP_FAILED) {
        error = errno_text("mmap(ring)");
        return nullptr;
    }
    src->ring_ = static_cast<std::uint8_t*>(map);

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(ifindex);
    if (::bind(src->fd_, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) {  // NOLINT
        error = errno_text("bind(" + options.interface + ")");
        return nullptr;
    }

    if (options.promiscuous) {
        packet_mreq mr{};
        mr.mr_ifindex = static_cast<int>(ifindex);
        mr.mr_type = PACKET_MR_PROMISC;
        if (::setsockopt(src->fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr) < 0) {
            error = errno_text("setsockopt(PACKET_ADD_MEMBERSHIP)");
            return nullptr;
        }
    }

    // Until the kernel hands a block over, it is not ours to read.
    for (std::size_t i = 0; i < options.block_count; ++i) {
        ASAN_POISON_MEMORY_REGION(src->block_ptr(i) + sizeof(tpacket_block_desc),  // NOLINT
                                  options.block_size - sizeof(tpacket_block_desc));
    }
    return src;
}

AFPacketSource::~AFPacketSource() {
    if (ring_ != nullptr) {
        ASAN_UNPOISON_MEMORY_REGION(ring_, ring_size_);
        ::munmap(ring_, ring_size_);
    }
    if (fd_ >= 0) ::close(fd_);
}

std::uint8_t* AFPacketSource::block_ptr(std::size_t i) const noexcept {
    return ring_ + (i * opt_.block_size);  // NOLINT(*-pointer-arithmetic): i < block_count
}

void AFPacketSource::release_current_block() noexcept {
    walker_.reset();
    std::uint8_t* block = block_ptr(current_);
    auto* desc = reinterpret_cast<tpacket_block_desc*>(block);  // NOLINT: kernel ABI, page-aligned
    // Poison first, then hand over: after the store the kernel may overwrite it.
    ASAN_POISON_MEMORY_REGION(block + sizeof(tpacket_block_desc),  // NOLINT
                              opt_.block_size - sizeof(tpacket_block_desc));
    __atomic_store_n(&desc->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
    own_block_ = false;
    current_ = (current_ + 1) % opt_.block_count;
}

PacketSource::Status AFPacketSource::fetch(PacketMeta& meta, ByteView& data) {
    for (;;) {
        if (own_block_) {
            switch (walker_->next(meta, data)) {
                case TPacketV3Block::Next::Packet:
                    return Status::Packet;
                case TPacketV3Block::Next::End:
                    release_current_block();
                    continue;
                case TPacketV3Block::Next::Corrupt: {
                    std::string why = std::string("corrupt ring block: ") + walker_->corruption();
                    release_current_block();
                    return fail(std::move(why));
                }
            }
        }

        std::uint8_t* block = block_ptr(current_);
        auto* desc = reinterpret_cast<tpacket_block_desc*>(block);  // NOLINT: kernel ABI
        // Acquire pairs with the kernel's release: once we see USER, the
        // packet bytes it wrote before flipping the flag are visible to us.
        const auto status = __atomic_load_n(&desc->hdr.bh1.block_status, __ATOMIC_ACQUIRE);
        if ((status & TP_STATUS_USER) != 0) {
            ASAN_UNPOISON_MEMORY_REGION(block, opt_.block_size);
            own_block_ = true;
            walker_ = std::make_unique<TPacketV3Block>(ByteView(block, opt_.block_size));
            continue;
        }

        pollfd pfd{fd_, POLLIN | POLLERR, 0};
        const int rc = ::poll(&pfd, 1, opt_.poll_timeout_ms);
        if (rc == 0 || (rc < 0 && errno == EINTR)) return Status::Timeout;
        if (rc < 0) return fail(errno_text("poll"));
        if ((pfd.revents & POLLERR) != 0) return fail("poll: socket error (interface down?)");
    }
}

AFPacketSource::Stats AFPacketSource::stats() {
    // PACKET_STATISTICS returns counts since the previous call, then resets.
    tpacket_stats_v3 st{};
    socklen_t len = sizeof st;
    if (::getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
        totals_.packets += st.tp_packets;
        totals_.drops += st.tp_drops;
    }
    return totals_;
}

}  // namespace netguard
