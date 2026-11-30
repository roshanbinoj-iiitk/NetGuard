#include <gtest/gtest.h>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "netguard/checksum.hpp"
#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

using namespace netguard;

namespace {
using Bytes = std::vector<std::uint8_t>;

// First frame (the SYN) of tests/data/tcp_http.pcap.
Bytes first_frame(const std::string& file) {
    std::string err;
    auto src = PcapSource::open(std::string(NETGUARD_TEST_DATA_DIR) + "/" + file, err);
    Frame f;
    EXPECT_EQ(src->next(f), PacketSource::Status::Packet);
    return Bytes(f.data().data(), f.data().data() + f.data().size());
}
}  // namespace

TEST(Checksum, Rfc1071Example) {
    // RFC 1071 section 3: 00 01 f2 03 f4 f5 f6 f7 sums to 0x2ddf0 -> 0xddf2,
    // complemented 0x220d.
    const Bytes b{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    EXPECT_EQ(checksum_add(0, ByteView(b.data(), b.size())), 0x2ddf0U);
    EXPECT_EQ(internet_checksum(ByteView(b.data(), b.size())), 0x220d);
}

TEST(Checksum, OddLengthPadsWithZero) {
    const Bytes odd{0x12, 0x34, 0x56};
    const Bytes padded{0x12, 0x34, 0x56, 0x00};
    EXPECT_EQ(internet_checksum(ByteView(odd.data(), odd.size())),
              internet_checksum(ByteView(padded.data(), padded.size())));
}

TEST(Checksum, RealIpHeaderVerifiesAndCorruptionIsCaught) {
    Bytes f = first_frame("tcp_http.pcap");
    DecodeOptions opt;
    opt.verify_checksums = true;
    EXPECT_EQ(decode_ethernet(ByteView(f.data(), f.size()), opt).ip_checksum, ChecksumStatus::Good);
    f[14 + 8] ^= 0x01;  // flip one bit of the TTL
    EXPECT_EQ(decode_ethernet(ByteView(f.data(), f.size()), opt).ip_checksum, ChecksumStatus::Bad);
}

TEST(Checksum, SampleTcpHoldsOnlyThePartialOffloadSum) {
    // The lab captures were taken on veths with TX checksum offload: the
    // kernel stored just the pseudo-header sum (CHECKSUM_PARTIAL) and nobody
    // finished it. So "bad" here is correct - and Wireshark agrees.
    Bytes f = first_frame("tcp_http.pcap");
    DecodeOptions opt;
    opt.verify_checksums = true;
    EXPECT_EQ(decode_ethernet(ByteView(f.data(), f.size()), opt).l4_checksum, ChecksumStatus::Bad);

    // Patch in the value Wireshark computes for this segment (0x0342):
    // an independent implementation, so this cross-checks ours.
    f[14 + 20 + 16] = 0x03;
    f[14 + 20 + 17] = 0x42;
    EXPECT_EQ(decode_ethernet(ByteView(f.data(), f.size()), opt).l4_checksum, ChecksumStatus::Good);
}

TEST(Checksum, OffloadedIsNotReportedAsBad) {
    Bytes f = first_frame("tcp_http.pcap");
    DecodeOptions opt;
    opt.verify_checksums = true;
    opt.checksum_offloaded = true;  // what TP_STATUS_CSUMNOTREADY tells live capture
    const Packet p = decode_ethernet(ByteView(f.data(), f.size()), opt);
    EXPECT_EQ(p.l4_checksum, ChecksumStatus::Offloaded);
    EXPECT_EQ(p.ip_checksum, ChecksumStatus::Good);  // IP header is never offloaded
}

TEST(Checksum, OffByDefault) {
    Bytes f = first_frame("tcp_http.pcap");
    const Packet p = decode_ethernet(ByteView(f.data(), f.size()));
    EXPECT_EQ(p.ip_checksum, ChecksumStatus::NotChecked);
    EXPECT_EQ(p.l4_checksum, ChecksumStatus::NotChecked);
}

TEST(Checksum, TruncatedSegmentIsUnverifiable) {
    Bytes f = first_frame("tcp_http.pcap");
    f.resize(f.size() - 4);  // lose some TCP option bytes
    DecodeOptions opt;
    opt.verify_checksums = true;
    const Packet p = decode_ethernet(ByteView(f.data(), f.size()), opt);
    EXPECT_NE(p.l4_checksum, ChecksumStatus::Bad);
}
