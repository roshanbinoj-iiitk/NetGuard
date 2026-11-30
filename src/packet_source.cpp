#include "netguard/packet_source.hpp"

#include <cstdio>
#include <cstdlib>
#include <utility>

namespace netguard {

Frame& Frame::operator=(Frame&& other) noexcept {
    if (this != &other) {
        release();
        owner_ = std::exchange(other.owner_, nullptr);
        meta_ = other.meta_;
        data_ = std::exchange(other.data_, ByteView{});
    }
    return *this;
}

void Frame::release() noexcept {
    if (owner_ != nullptr) {
        owner_->return_frame();
        owner_ = nullptr;
        data_ = ByteView{};
    }
}

PacketSource::~PacketSource() {
    if (live_frames_ != 0) {
        // A Frame would be left pointing into freed memory. Crash loudly now
        // rather than corrupt memory silently later.
        // NOLINTNEXTLINE(*-pro-type-vararg): plain stdio, no allocation while aborting
        std::fprintf(stderr, "netguard: PacketSource destroyed while %d Frame(s) still alive\n",
                     live_frames_);
        std::abort();
    }
}

PacketSource::Status PacketSource::fail(std::string message) {
    error_ = std::move(message);
    return Status::Error;
}

PacketSource::Status PacketSource::next(Frame& out) {
    out.release();
    if (live_frames_ != 0) {
        return fail("next() called while another Frame from this source is still alive");
    }
    PacketMeta meta;
    ByteView data;
    const Status s = fetch(meta, data);
    if (s == Status::Packet) {
        out = Frame(this, meta, data);
        ++live_frames_;
    }
    return s;
}

std::unique_ptr<PcapSource> PcapSource::open(const std::string& path, std::string& error) {
    std::unique_ptr<PcapSource> src(new PcapSource());
    if (!src->reader_.open_file(path)) {
        error = src->reader_.error();
        return nullptr;
    }
    return src;
}

std::unique_ptr<PcapSource> PcapSource::from_bytes(std::vector<std::uint8_t> bytes,
                                                   std::string& error) {
    std::unique_ptr<PcapSource> src(new PcapSource());
    if (!src->reader_.open_bytes(std::move(bytes))) {
        error = src->reader_.error();
        return nullptr;
    }
    return src;
}

PacketSource::Status PcapSource::fetch(PacketMeta& meta, ByteView& data) {
    PcapRecord rec;
    switch (reader_.next(rec)) {
        case PcapReader::Next::Record:
            meta.ts_sec = rec.ts_sec;
            meta.ts_frac = rec.ts_frac;
            meta.resolution = reader_.header().resolution;
            meta.caplen = rec.incl_len;
            meta.wire_len = rec.orig_len;
            data = rec.data;
            return Status::Packet;
        case PcapReader::Next::End:
            return Status::End;
        case PcapReader::Next::Error:
            return fail(reader_.error());
    }
    return fail("unreachable");
}

}  // namespace netguard
