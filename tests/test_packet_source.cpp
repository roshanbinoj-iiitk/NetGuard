#include <gtest/gtest.h>
#include <linux/if_packet.h>

#include <cstring>
#include <string>
#include <vector>

#include "netguard/af_packet_source.hpp"
#include "netguard/packet_source.hpp"

using namespace netguard;

namespace {
std::unique_ptr<PcapSource> open_sample(const char* name) {
    std::string err;
    auto s = PcapSource::open(std::string(NETGUARD_TEST_DATA_DIR) + "/" + name, err);
    EXPECT_TRUE(s) << err;
    return s;
}
}  // namespace

TEST(PcapSource, YieldsEveryRecordThenEnd) {
    auto src = open_sample("icmp.pcap");
    Frame f;
    int n = 0;
    while (src->next(f) == PacketSource::Status::Packet) {
        EXPECT_EQ(f.data().size(), f.meta().caplen);
        EXPECT_EQ(f.meta().wire_len, 98U);
        ++n;
    }
    EXPECT_EQ(n, 8);
    EXPECT_EQ(src->next(f), PacketSource::Status::End);
}

TEST(PcapSource, OpenErrors) {
    std::string err;
    EXPECT_FALSE(PcapSource::open("/nonexistent.pcap", err));
    EXPECT_NE(err.find("cannot open"), std::string::npos);
    EXPECT_FALSE(PcapSource::from_bytes(std::vector<std::uint8_t>(5), err));
}

TEST(FrameLease, NextRefusesWhileAnotherFrameIsAlive) {
    auto src = open_sample("udp.pcap");
    Frame a;
    ASSERT_EQ(src->next(a), PacketSource::Status::Packet);
    EXPECT_EQ(src->live_frames(), 1);
    Frame b;
    EXPECT_EQ(src->next(b), PacketSource::Status::Error);  // `a` still holds the bytes
    EXPECT_NE(src->error().find("still alive"), std::string::npos);
}

TEST(FrameLease, ReusingTheSameFrameReleasesIt) {
    auto src = open_sample("udp.pcap");
    Frame f;
    for (int i = 0; i < 6; ++i) ASSERT_EQ(src->next(f), PacketSource::Status::Packet);
    EXPECT_EQ(src->live_frames(), 1);
    f.release();
    EXPECT_EQ(src->live_frames(), 0);
    EXPECT_FALSE(f);
}

TEST(FrameLease, MoveTransfersTheLease) {
    auto src = open_sample("udp.pcap");
    Frame a;
    ASSERT_EQ(src->next(a), PacketSource::Status::Packet);
    Frame b = std::move(a);
    EXPECT_FALSE(a);  // NOLINT(bugprone-use-after-move): checking the moved-from state
    EXPECT_TRUE(b);
    EXPECT_EQ(src->live_frames(), 1);
}

TEST(FrameLeaseDeathTest, DestroyingSourceWithLiveFrameAborts) {
    EXPECT_DEATH(
        {
            Frame f;
            auto src = open_sample("udp.pcap");
            (void)src->next(f);
            src.reset();  // f would dangle: must abort, not continue
        },
        "destroyed while 1 Frame");
}

// ---------------------------------------------------------------- TPACKET_V3 block walker

namespace {
// Build a synthetic ring block exactly as the kernel lays it out.
struct BlockBuilder {
    std::vector<std::uint8_t> mem = std::vector<std::uint8_t>(4096, 0);
    std::vector<std::size_t> starts;

    void add(std::uint32_t sec, const std::vector<std::uint8_t>& pkt, std::uint32_t status = 0) {
        const std::size_t at = starts.empty() ? 64 : starts.back() + 256;
        starts.push_back(at);
        tpacket3_hdr h{};
        h.tp_sec = sec;
        h.tp_nsec = 123456789;
        h.tp_snaplen = static_cast<std::uint32_t>(pkt.size());
        h.tp_len = static_cast<std::uint32_t>(pkt.size()) + 10;
        h.tp_status = status;
        h.tp_mac = 80;
        h.hv1.tp_vlan_tci = 0x2005;
        std::memcpy(mem.data() + at, &h, sizeof h);
        std::memcpy(mem.data() + at + h.tp_mac, pkt.data(), pkt.size());
    }
    std::vector<std::uint8_t> finish() {
        for (std::size_t i = 0; i + 1 < starts.size(); ++i) {
            tpacket3_hdr h{};
            std::memcpy(&h, mem.data() + starts[i], sizeof h);
            h.tp_next_offset = static_cast<std::uint32_t>(starts[i + 1] - starts[i]);
            std::memcpy(mem.data() + starts[i], &h, sizeof h);
        }
        tpacket_block_desc d{};
        d.version = 1;
        d.hdr.bh1.num_pkts = static_cast<std::uint32_t>(starts.size());
        d.hdr.bh1.offset_to_first_pkt = starts.empty() ? 0 : static_cast<std::uint32_t>(starts[0]);
        std::memcpy(mem.data(), &d, sizeof d);
        return mem;
    }
};
}  // namespace

TEST(TPacketV3Block, WalksPacketsAndMetadata) {
    BlockBuilder b;
    b.add(100, {1, 2, 3});
    b.add(101, {4, 5}, TP_STATUS_CSUMNOTREADY | TP_STATUS_VLAN_VALID);
    const auto mem = b.finish();
    TPacketV3Block walker(ByteView(mem.data(), mem.size()));
    EXPECT_EQ(walker.num_packets(), 2U);

    PacketMeta m;
    ByteView d;
    ASSERT_EQ(walker.next(m, d), TPacketV3Block::Next::Packet);
    EXPECT_EQ(m.ts_sec, 100U);
    EXPECT_EQ(m.ts_frac, 123456U);  // ns -> us
    EXPECT_EQ(m.caplen, 3U);
    EXPECT_EQ(m.wire_len, 13U);
    EXPECT_FALSE(m.checksum_offloaded);
    EXPECT_EQ(d.data(), mem.data() + 64 + 80);  // in place: zero copy
    ASSERT_EQ(walker.next(m, d), TPacketV3Block::Next::Packet);
    EXPECT_TRUE(m.checksum_offloaded);
    ASSERT_TRUE(m.stripped_vlan);
    EXPECT_EQ(*m.stripped_vlan, 5);
    EXPECT_EQ(m.wire_len, 12U + 4U);  // the stripped tag still counts on the wire
    EXPECT_EQ(d.be16(0), 0x0405);
    EXPECT_EQ(walker.next(m, d), TPacketV3Block::Next::End);
}

TEST(TPacketV3Block, RejectsOffsetsOutsideTheBlock) {
    BlockBuilder b;
    b.add(1, {1, 2, 3});
    auto mem = b.finish();
    tpacket3_hdr h{};
    std::memcpy(&h, mem.data() + 64, sizeof h);
    h.tp_snaplen = 100000;  // claims more data than the block holds
    std::memcpy(mem.data() + 64, &h, sizeof h);
    TPacketV3Block walker(ByteView(mem.data(), mem.size()));
    PacketMeta m;
    ByteView d;
    EXPECT_EQ(walker.next(m, d), TPacketV3Block::Next::Corrupt);
    EXPECT_STREQ(walker.corruption(), "packet data outside block");
}

TEST(TPacketV3Block, RejectsZeroNextOffset) {
    BlockBuilder b;
    b.add(1, {1});
    b.add(2, {2});
    auto mem = b.finish();
    tpacket3_hdr h{};
    std::memcpy(&h, mem.data() + 64, sizeof h);
    h.tp_next_offset = 0;  // would loop on the same packet forever
    std::memcpy(mem.data() + 64, &h, sizeof h);
    TPacketV3Block walker(ByteView(mem.data(), mem.size()));
    PacketMeta m;
    ByteView d;
    EXPECT_EQ(walker.next(m, d), TPacketV3Block::Next::Corrupt);
}

TEST(TPacketV3Block, TinyBlockIsCorruptNotACrash) {
    const std::vector<std::uint8_t> mem(8, 0xff);
    TPacketV3Block walker(ByteView(mem.data(), mem.size()));
    PacketMeta m;
    ByteView d;
    EXPECT_EQ(walker.next(m, d), TPacketV3Block::Next::Corrupt);
}
