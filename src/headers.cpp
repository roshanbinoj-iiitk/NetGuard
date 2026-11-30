#include "netguard/headers.hpp"

namespace netguard {

ParseResult<EthernetView> EthernetView::parse(ByteView frame) noexcept {
    if (!frame.has(0, kMinHeaderLen)) return ParseError::TruncatedEthernet;
    // Walk VLAN tags: each one inserts TPID(2) + TCI(2) before the real
    // ethertype, so the ethertype moves 4 bytes further per tag.
    std::size_t type_off = 12;
    std::uint8_t vlans = 0;
    for (;;) {
        const std::uint16_t type = frame.be16(type_off).value_or(0);
        if (type != kEthertypeVlan && type != kEthertypeQinQ) break;
        if (vlans == kMaxVlanTags) break;  // deeper stacks: report as unsupported ethertype
        if (!frame.has(type_off, 6)) return ParseError::TruncatedVlan;  // TPID+TCI+next type
        type_off += 4;
        ++vlans;
    }
    return EthernetView(frame, static_cast<std::uint8_t>(type_off + 2), vlans);
}

ParseResult<Ipv4View> Ipv4View::parse(ByteView bytes) noexcept {
    if (!bytes.has(0, kMinHeaderLen)) return ParseError::TruncatedIpv4;
    const std::uint8_t ver_ihl = bytes.u8(0).value_or(0);
    if ((ver_ihl >> 4U) != 4) return ParseError::BadIpVersion;
    const auto header_len = static_cast<std::uint8_t>((ver_ihl & 0x0FU) * 4U);  // 32-bit words
    if (header_len < kMinHeaderLen) return ParseError::BadIpHeaderLength;
    if (!bytes.has(0, header_len)) return ParseError::TruncatedIpv4;  // options cut off
    if (bytes.be16(2).value_or(0) < header_len) return ParseError::BadIpHeaderLength;
    return Ipv4View(bytes, header_len);
}

ByteView Ipv4View::payload() const noexcept {
    const std::size_t end = captured_all() ? total_len() : bytes_.size();
    return bytes_.sub(header_len_, end - header_len_).value_or(ByteView{});
}

ParseResult<TcpView> TcpView::parse(ByteView segment) noexcept {
    if (!segment.has(0, kMinHeaderLen)) return ParseError::TruncatedTcp;
    const auto header_len = static_cast<std::uint8_t>((segment.u8(12).value_or(0) >> 4U) * 4U);
    if (header_len < kMinHeaderLen) return ParseError::BadTcpHeaderLength;
    if (!segment.has(0, header_len)) return ParseError::TruncatedTcp;  // options cut off
    return TcpView(segment, header_len);
}

ParseResult<UdpView> UdpView::parse(ByteView datagram) noexcept {
    if (!datagram.has(0, kHeaderLen)) return ParseError::TruncatedUdp;
    if (datagram.be16(4).value_or(0) < kHeaderLen) return ParseError::BadUdpLength;
    return UdpView(datagram);
}

ParseResult<IcmpView> IcmpView::parse(ByteView message) noexcept {
    if (!message.has(0, kMinLen)) return ParseError::TruncatedIcmp;
    return IcmpView(message);
}

const char* to_string(ParseError e) noexcept {
    switch (e) {
        case ParseError::None:
            return "none";
        case ParseError::TruncatedEthernet:
            return "truncated-ethernet";
        case ParseError::TruncatedVlan:
            return "truncated-vlan";
        case ParseError::UnsupportedEthertype:
            return "unsupported-ethertype";
        case ParseError::TruncatedIpv4:
            return "truncated-ipv4";
        case ParseError::BadIpVersion:
            return "bad-ip-version";
        case ParseError::BadIpHeaderLength:
            return "bad-ip-header-length";
        case ParseError::BadIpTotalLength:
            return "bad-ip-total-length";
        case ParseError::TruncatedTcp:
            return "truncated-tcp";
        case ParseError::BadTcpHeaderLength:
            return "bad-tcp-header-length";
        case ParseError::TruncatedUdp:
            return "truncated-udp";
        case ParseError::BadUdpLength:
            return "bad-udp-length";
        case ParseError::TruncatedIcmp:
            return "truncated-icmp";
    }
    return "unknown";
}

}  // namespace netguard
