#include "netguard/format.hpp"

#include <array>

namespace netguard {

std::string format_timestamp(std::uint32_t sec, std::uint32_t frac, TimestampResolution res) {
    // The fraction is zero-padded: 5 us -> ".000005", 5 ns -> ".000000005".
    const std::size_t digits = res == TimestampResolution::Nano ? 9 : 6;
    std::string fraction = std::to_string(frac);
    if (fraction.size() < digits) fraction.insert(0, digits - fraction.size(), '0');
    return std::to_string(sec) + "." + fraction;
}

std::string format_ipv4(std::uint32_t addr) {
    return std::to_string((addr >> 24U) & 0xFFU) + "." + std::to_string((addr >> 16U) & 0xFFU) +
           "." + std::to_string((addr >> 8U) & 0xFFU) + "." + std::to_string(addr & 0xFFU);
}

std::string format_tcp_flags(std::uint8_t flags) {
    // Same letters and order as tcpdump's print-tcp.c, so output lines up.
    struct Flag {
        std::uint8_t bit;
        char letter;
    };
    constexpr std::array<Flag, 8> kFlags{{{kTcpFin, 'F'},
                                          {kTcpSyn, 'S'},
                                          {kTcpRst, 'R'},
                                          {kTcpPsh, 'P'},
                                          {kTcpAck, '.'},
                                          {kTcpUrg, 'U'},
                                          {kTcpEce, 'E'},
                                          {kTcpCwr, 'W'}}};
    std::string out;
    for (const auto& f : kFlags) {
        if ((flags & f.bit) != 0) out += f.letter;
    }
    return out.empty() ? "none" : out;
}

namespace {

const char* protocol_name(std::uint8_t proto) {
    switch (proto) {
        case kProtoIcmp:
            return "ICMP";
        case kProtoTcp:
            return "TCP";
        case kProtoUdp:
            return "UDP";
        default:
            return nullptr;
    }
}

// 0x0806 -> "0x0806"
std::string hex16(std::uint16_t v) {
    constexpr std::array<char, 16> kDigits{'0', '1', '2', '3', '4', '5', '6', '7',
                                           '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    std::string out = "0x";
    for (unsigned shift = 12;; shift -= 4) {
        out += kDigits.at((unsigned{v} >> shift) & 0xFU);
        if (shift == 0) break;
    }
    return out;
}

std::string endpoint(std::uint32_t addr, std::uint16_t port) {
    return format_ipv4(addr) + ":" + std::to_string(port);
}

std::string annotations(const PacketMeta& meta, const Packet& pkt) {
    std::string out;
    std::string vlans;
    if (meta.stripped_vlan) vlans = std::to_string(*meta.stripped_vlan);
    if (pkt.eth) {
        for (std::size_t i = 0; i < pkt.eth->vlan_count(); ++i) {
            vlans += (vlans.empty() ? "" : ",") + std::to_string(pkt.eth->vlan_id(i));
        }
    }
    if (!vlans.empty()) out += " vlan=" + vlans;
    if (pkt.ipv4) {
        if (!pkt.ipv4->options().empty()) {
            out += " ipopts=" + std::to_string(pkt.ipv4->options().size());
        }
        if (pkt.ip_truncated) out += " ip-trunc";
    }
    if (pkt.ip_checksum != ChecksumStatus::NotChecked) {
        out += std::string(" ipcsum=") + to_string(pkt.ip_checksum);
    }
    if (pkt.l4_checksum != ChecksumStatus::NotChecked) {
        out += std::string(" l4csum=") + to_string(pkt.l4_checksum);
    }
    return out;
}

}  // namespace

std::string format_packet_line(const PacketMeta& meta, const Packet& pkt) {
    std::string line = format_timestamp(meta.ts_sec, meta.ts_frac, meta.resolution);
    const std::string len = " len=" + std::to_string(meta.wire_len);
    const std::string extra = annotations(meta, pkt);
    const std::string err =
        pkt.error == ParseError::None ? std::string() : std::string(" ERR=") + to_string(pkt.error);

    if (!pkt.eth) return line + err + len + extra;  // not even an Ethernet header
    if (!pkt.ipv4) {
        const bool unsupported = pkt.error == ParseError::UnsupportedEthertype;
        return line + " ETH ethertype=" + hex16(pkt.eth->ethertype()) + (unsupported ? "" : err) +
               len + extra;
    }

    const Ipv4View& ip = *pkt.ipv4;
    line += " IPv4 ";
    if (const char* name = protocol_name(ip.protocol())) {
        line += name;
    } else {
        line += "proto=" + std::to_string(ip.protocol());
    }

    if (pkt.tcp) {
        line += " " + endpoint(ip.src(), pkt.tcp->src_port()) + " -> " +
                endpoint(ip.dst(), pkt.tcp->dst_port()) + " [" +
                format_tcp_flags(pkt.tcp->flags()) + "]";
    } else if (pkt.udp) {
        line += " " + endpoint(ip.src(), pkt.udp->src_port()) + " -> " +
                endpoint(ip.dst(), pkt.udp->dst_port());
    } else {
        line += " " + format_ipv4(ip.src()) + " -> " + format_ipv4(ip.dst());
        if (pkt.icmp) {
            line += " type=" + std::to_string(pkt.icmp->type()) +
                    " code=" + std::to_string(pkt.icmp->code());
        }
    }
    if (ip.is_fragment()) {
        line += " frag=" + std::to_string(ip.frag_offset()) + (ip.more_fragments() ? "+" : "");
    }

    line += err + len;
    if (pkt.error == ParseError::None && (pkt.tcp || pkt.udp)) {
        line += " payload=" + std::to_string(pkt.payload_len);
    }
    return line + extra;
}

}  // namespace netguard
