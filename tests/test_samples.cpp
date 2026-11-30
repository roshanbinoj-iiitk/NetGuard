// Read the real captures from the lab (tests/data/) end to end.
#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "netguard/format.hpp"
#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

using namespace netguard;

namespace {

// Same path as netguard-cli --pcap: PcapSource -> Frame -> decode -> format.
std::vector<std::string> lines_for(const std::string& name) {
    std::string error;
    auto src = PcapSource::open(std::string(NETGUARD_TEST_DATA_DIR) + "/" + name, error);
    EXPECT_TRUE(src) << error;
    std::vector<std::string> out;
    if (!src) return out;
    Frame f;
    PacketSource::Status s{};
    while ((s = src->next(f)) == PacketSource::Status::Packet) {
        DecodeOptions opt;
        opt.wire_len = f.meta().wire_len;
        out.push_back(format_packet_line(f.meta(), decode_ethernet(f.data(), opt)));
    }
    EXPECT_EQ(s, PacketSource::Status::End) << src->error();
    return out;
}

}  // namespace

TEST(Samples, Icmp) {
    const auto lines = lines_for("icmp.pcap");
    ASSERT_EQ(lines.size(), 8U);  // 4 echo requests + 4 replies
    EXPECT_EQ(lines[0], "1794294549.626795 IPv4 ICMP 10.10.1.2 -> 10.10.2.2 type=8 code=0 len=98");
    EXPECT_EQ(lines[1], "1794294549.626826 IPv4 ICMP 10.10.2.2 -> 10.10.1.2 type=0 code=0 len=98");
}

TEST(Samples, TcpHandshakeAndHttp) {
    const auto lines = lines_for("tcp_http.pcap");
    ASSERT_EQ(lines.size(), 13U);
    EXPECT_EQ(lines[0],
              "1794294552.298690 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [S] len=74 payload=0");
    EXPECT_EQ(lines[1],
              "1794294552.298724 IPv4 TCP 10.10.2.2:80 -> 10.10.1.2:35686 [S.] len=74 payload=0");
    EXPECT_EQ(lines[2],
              "1794294552.298741 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [.] len=66 payload=0");
    EXPECT_EQ(lines[3],  // the HTTP GET
              "1794294552.298836 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [P.] len=139 payload=73");
}

TEST(Samples, Udp) {
    const auto lines = lines_for("udp.pcap");
    ASSERT_EQ(lines.size(), 6U);
    EXPECT_EQ(lines[0],
              "1794294554.372127 IPv4 UDP 10.10.1.2:35392 -> 10.10.2.2:9999 len=47 payload=5");
}

TEST(Samples, EdgeVlanOptionsFragments) {
    // Week 2 lab capture on VLAN 100 (dumpcap: nanosecond timestamps).
    const auto lines = lines_for("edge.pcap");
    ASSERT_EQ(lines.size(), 18U);
    EXPECT_EQ(lines[0], "1796059795.555962027 ETH ethertype=0x0806 len=46 vlan=100");
    EXPECT_EQ(lines[2],  // ping -R: record-route option = 40 bytes of IP options
              "1796059795.555991584 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 type=8 code=0 len=142 "
              "vlan=100 ipopts=40");
    EXPECT_EQ(lines[6],  // 3000-byte ping, first fragment: ICMP header present
              "1796059795.762046779 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 type=8 code=0 frag=0+ "
              "len=1518 vlan=100");
    EXPECT_EQ(
        lines[7],
        "1796059795.762077423 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 frag=1480+ len=1518 vlan=100");
    EXPECT_EQ(
        lines[8],
        "1796059795.762080207 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 frag=2960 len=86 vlan=100");
}
