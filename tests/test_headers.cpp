// Week-2 edge cases: VLAN tags, IPv4 options, TCP data offsets, invalid
// lengths, truncation and fragments - all with hand-written bytes.
#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include "netguard/format.hpp"
#include "netguard/headers.hpp"
#include "netguard/packet.hpp"

using namespace netguard;

namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes macs() {
    return {2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1};
}

void put16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8U));
    b.push_back(static_cast<std::uint8_t>(v));
}

// IPv4 header with `opts` option bytes (multiple of 4), protocol, payload length.
Bytes ipv4(std::uint8_t proto, std::uint16_t payload, const Bytes& opts = {},
           std::uint16_t flags_frag = 0) {
    const auto hl = static_cast<std::uint8_t>(20 + opts.size());
    Bytes b{static_cast<std::uint8_t>(0x40U | (hl / 4U)), 0};
    put16(b, static_cast<std::uint16_t>(hl + payload));
    put16(b, 0x1234);
    put16(b, flags_frag);
    b.push_back(64);
    b.push_back(proto);
    put16(b, 0);  // checksum (filled by tests that need it)
    b.insert(b.end(), {10, 10, 1, 2, 10, 10, 2, 2});
    b.insert(b.end(), opts.begin(), opts.end());
    return b;
}

Bytes udp8(std::uint16_t len) {
    Bytes b;
    put16(b, 40000);
    put16(b, 9999);
    put16(b, len);
    put16(b, 0);
    return b;
}

Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

Bytes eth(std::uint16_t type) {
    Bytes b = macs();
    put16(b, type);
    return b;
}

Bytes vlan_eth(std::uint16_t tpid, std::uint16_t tci, std::uint16_t type) {
    Bytes b = macs();
    put16(b, tpid);
    put16(b, tci);
    put16(b, type);
    return b;
}

Packet decode(const Bytes& b, DecodeOptions opt = {}) {
    return decode_ethernet(ByteView(b.data(), b.size()), opt);
}

std::string line(const Bytes& b, DecodeOptions opt = {}) {
    PacketMeta m;
    m.ts_sec = 1;
    m.caplen = m.wire_len = static_cast<std::uint32_t>(b.size());
    return format_packet_line(m, decode(b, opt));
}

const Bytes kUdpHello = cat({ipv4(kProtoUdp, 13), udp8(13), {'h', 'e', 'l', 'l', 'o'}});

}  // namespace

TEST(ParseResult, HoldsValueOrError) {
    const ParseResult<int> good(42);
    EXPECT_TRUE(good);
    EXPECT_EQ(good.value(), 42);
    EXPECT_EQ(good.error(), ParseError::None);
    const ParseResult<int> bad(ParseError::TruncatedTcp);
    EXPECT_FALSE(bad);
    EXPECT_EQ(bad.error(), ParseError::TruncatedTcp);
    EXPECT_DEATH((void)bad.value(), "");  // misuse is loud, not silent garbage
}

TEST(EthernetView, ZeroCopyAccessorsPointIntoTheFrame) {
    const Bytes f = cat({eth(0x0800), kUdpHello});
    const auto e = EthernetView::parse(ByteView(f.data(), f.size()));
    ASSERT_TRUE(e);
    EXPECT_EQ(e.value().dst_mac().data(), f.data());  // a view, not a copy
    EXPECT_EQ(e.value().src_mac().data(), f.data() + 6);
    EXPECT_EQ(e.value().payload().data(), f.data() + 14);
    EXPECT_EQ(e.value().header_len(), 14U);
    EXPECT_EQ(e.value().vlan_count(), 0U);
}

TEST(Vlan, SingleTag) {
    const Bytes f = cat({vlan_eth(0x8100, 0x2064, 0x0800), kUdpHello});  // PCP 1, VID 100
    const Packet p = decode(f);
    ASSERT_TRUE(p.eth);
    EXPECT_EQ(p.eth->vlan_count(), 1U);
    EXPECT_EQ(p.eth->vlan_id(0), 100);
    EXPECT_EQ(p.eth->header_len(), 18U);
    EXPECT_EQ(p.error, ParseError::None);
    ASSERT_TRUE(p.udp);
    EXPECT_EQ(line(f),
              "1.000000 IPv4 UDP 10.10.1.2:40000 -> 10.10.2.2:9999 len=51 payload=5 vlan=100");
}

TEST(Vlan, QinQTwoTags) {
    Bytes f = macs();
    put16(f, 0x88a8);  // outer service tag
    put16(f, 10);
    put16(f, 0x8100);  // inner customer tag
    put16(f, 20);
    put16(f, 0x0800);
    f = cat({f, kUdpHello});
    const Packet p = decode(f);
    ASSERT_TRUE(p.eth);
    EXPECT_EQ(p.eth->vlan_count(), 2U);
    EXPECT_EQ(p.eth->vlan_id(0), 10);
    EXPECT_EQ(p.eth->vlan_id(1), 20);
    EXPECT_TRUE(p.udp);
    EXPECT_NE(line(f).find("vlan=10,20"), std::string::npos);
}

TEST(Vlan, TruncatedTag) {
    Bytes f = macs();
    put16(f, 0x8100);
    put16(f, 100);  // TCI present, inner ethertype missing
    EXPECT_EQ(decode(f).error, ParseError::TruncatedVlan);
    EXPECT_EQ(line(f), "1.000000 ERR=truncated-vlan len=16");
}

TEST(Vlan, TaggedNonIpIsUnsupportedNotMalformed) {
    Bytes f = vlan_eth(0x8100, 7, 0x0806);
    f.resize(f.size() + 28, 0);
    const Packet p = decode(f);
    EXPECT_EQ(p.error, ParseError::UnsupportedEthertype);
    EXPECT_EQ(line(f), "1.000000 ETH ethertype=0x0806 len=46 vlan=7");
}

TEST(Ipv4Options, ParsedAndSkipped) {
    // 4 bytes of options: NOP NOP NOP End-of-list. Transport starts after them.
    const Bytes f =
        cat({eth(0x0800), ipv4(kProtoUdp, 13, {1, 1, 1, 0}), udp8(13), {'h', 'e', 'l', 'l', 'o'}});
    const Packet p = decode(f);
    ASSERT_TRUE(p.ipv4);
    EXPECT_EQ(p.ipv4->header_len(), 24U);
    EXPECT_EQ(p.ipv4->options().size(), 4U);
    ASSERT_TRUE(p.udp);
    EXPECT_EQ(p.udp->dst_port(), 9999);
    EXPECT_NE(line(f).find("ipopts=4"), std::string::npos);
}

TEST(TcpDataOffset, OptionsAreNotPayload) {
    // data offset 8 = 32-byte header (12 bytes of options), 3 bytes of data.
    Bytes tcp = {0xc8, 0x22, 0x00, 0x50, 0,    0,    0, 1, 0, 0,
                 0,    0,    0x80, 0x18, 0xff, 0xff, 0, 0, 0, 0};
    tcp.resize(32, 1);  // NOP options
    tcp.insert(tcp.end(), {'a', 'b', 'c'});
    const Bytes f = cat({eth(0x0800), ipv4(kProtoTcp, 35), tcp});
    const Packet p = decode(f);
    ASSERT_TRUE(p.tcp) << to_string(p.error);
    EXPECT_EQ(p.tcp->header_len(), 32U);
    EXPECT_EQ(p.tcp->options().size(), 12U);
    EXPECT_EQ(p.payload_len, 3U);
    EXPECT_EQ(format_tcp_flags(p.tcp->flags()), "P.");
}

TEST(TcpDataOffset, LargerThanIpPayloadIsInvalid) {
    // Header claims 60 bytes of TCP header but IP says the segment is 20 bytes.
    Bytes tcp = {0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x02, 0, 0, 0, 0, 0, 0};
    tcp.resize(60, 0);
    const Bytes f = cat({eth(0x0800), ipv4(kProtoTcp, 20), tcp});
    EXPECT_EQ(decode(f).error, ParseError::BadTcpHeaderLength);
}

TEST(InvalidLengths, TotalLengthBeyondWireLength) {
    Bytes f = cat({eth(0x0800), kUdpHello});
    f[14 + 3] = 200;  // IP says 200 bytes; the wire carried 47
    DecodeOptions opt;
    opt.wire_len = static_cast<std::uint32_t>(f.size());
    EXPECT_EQ(decode(f, opt).error, ParseError::BadIpTotalLength);
}

TEST(InvalidLengths, SnaplenTruncationIsNotAnError) {
    // Captured 44 of 47 bytes (snaplen): headers complete, 3 payload bytes
    // missing, wire length 47 - the header is honest.
    const Bytes full = cat({eth(0x0800), kUdpHello});
    const Bytes cut(full.begin(), full.begin() + 44);
    DecodeOptions opt;
    opt.wire_len = 47;
    const Packet p = decode(cut, opt);
    EXPECT_EQ(p.error, ParseError::None);
    EXPECT_TRUE(p.ip_truncated);
    EXPECT_EQ(p.payload_len, 5U);  // from the length fields, not the capture
}

TEST(InvalidLengths, UdpLengthLargerThanIpUsesSmaller) {
    Bytes f = cat({eth(0x0800), kUdpHello});
    f[14 + 20 + 5] = 200;  // UDP length 200, IP payload only 13
    const Packet p = decode(f);
    ASSERT_TRUE(p.udp);
    EXPECT_EQ(p.payload_len, 5U);
}

TEST(Fragments, FirstFragmentKeepsTransportHeader) {
    // MF set, offset 0: the UDP header is here, more pieces follow.
    const Bytes f =
        cat({eth(0x0800), ipv4(kProtoUdp, 13, {}, 0x2000), udp8(13), {'h', 'e', 'l', 'l', 'o'}});
    const Packet p = decode(f);
    ASSERT_TRUE(p.ipv4);
    EXPECT_TRUE(p.ipv4->is_fragment());
    EXPECT_TRUE(p.ipv4->more_fragments());
    EXPECT_TRUE(p.udp);
    EXPECT_EQ(line(f),
              "1.000000 IPv4 UDP 10.10.1.2:40000 -> 10.10.2.2:9999 frag=0+ len=47 payload=5");
}

TEST(Fragments, MiddleFragmentFlaggedNotReassembled) {
    const Bytes f = cat({eth(0x0800), ipv4(kProtoUdp, 8, {}, 0x2000 | 185), Bytes(8, 0xAA)});
    const Packet p = decode(f);
    EXPECT_FALSE(p.udp);  // these bytes are mid-datagram, not a UDP header
    EXPECT_EQ(p.ipv4->frag_offset(), 1480U);
    EXPECT_NE(line(f).find("frag=1480+"), std::string::npos);
}

TEST(Truncation, EveryPrefixOfAValidFrameIsHandled) {
    // Cut a VLAN + options + TCP frame at every length: never a crash, and
    // the error always names a layer.
    Bytes tcp = {0xc8, 0x22, 0x00, 0x50, 0,    0,    0, 1, 0, 0,
                 0,    0,    0x60, 0x02, 0xff, 0xff, 0, 0, 0, 0};
    tcp.resize(24, 1);
    const Bytes full = cat({vlan_eth(0x8100, 5, 0x0800), ipv4(kProtoTcp, 24, {1, 1, 1, 1}), tcp});
    ASSERT_EQ(decode(full).error, ParseError::None);
    for (std::size_t n = 0; n < full.size(); ++n) {
        const Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        const Packet p = decode(cut);
        EXPECT_NE(p.error, ParseError::None) << "prefix length " << n;
        (void)line(cut);
    }
}
