#include "netguard/checksum.hpp"
#include "netguard/packet.hpp"

namespace netguard {
namespace {

void verify_l4_checksum(const Ipv4View& ip, ByteView segment, std::uint16_t field,
                        const DecodeOptions& opt, Packet& pkt) {
    if (opt.checksum_offloaded) {
        pkt.l4_checksum = ChecksumStatus::Offloaded;
    } else if (ip.is_fragment() || !ip.captured_all()) {
        pkt.l4_checksum = ChecksumStatus::Unverifiable;  // covers bytes we don't have
    } else if (pkt.udp && field == 0) {
        pkt.l4_checksum = ChecksumStatus::Absent;
    } else {
        const bool ok = ipv4_l4_checksum(ip.src(), ip.dst(), ip.protocol(), segment) == 0;
        pkt.l4_checksum = ok ? ChecksumStatus::Good : ChecksumStatus::Bad;
    }
}

ParseError decode_transport(const Ipv4View& ip, const DecodeOptions& opt, Packet& pkt) {
    // Later fragments start in the middle of the original datagram: there is
    // no transport header to read. We flag fragments; we never reassemble.
    if (ip.frag_offset() != 0) return ParseError::None;

    const ByteView l4 = ip.payload();
    const std::uint32_t l4_len = ip.l4_len();
    switch (ip.protocol()) {
        case kProtoTcp: {
            // A data offset larger than the IP payload is a lying header, not
            // a short capture - check it before parse() calls it truncation.
            const std::uint32_t doff = (l4.u8(12).value_or(0) >> 4U) * 4U;
            if (l4.has(0, TcpView::kMinHeaderLen) && doff > l4_len) {
                return ParseError::BadTcpHeaderLength;
            }
            const auto tcp = TcpView::parse(l4);
            if (!tcp) return tcp.error();
            pkt.tcp = tcp.value();
            pkt.payload_len = l4_len - static_cast<std::uint32_t>(pkt.tcp->header_len());
            if (opt.verify_checksums) verify_l4_checksum(ip, l4, pkt.tcp->checksum(), opt, pkt);
            return ParseError::None;
        }
        case kProtoUdp: {
            const auto udp = UdpView::parse(l4);
            if (!udp) return udp.error();
            pkt.udp = udp.value();
            // Like tcpdump: trust the smaller of the UDP and IP lengths.
            const std::uint32_t len = pkt.udp->length() < l4_len ? pkt.udp->length() : l4_len;
            pkt.payload_len =
                len >= UdpView::kHeaderLen ? len - std::uint32_t{UdpView::kHeaderLen} : 0;
            if (opt.verify_checksums) verify_l4_checksum(ip, l4, pkt.udp->checksum(), opt, pkt);
            return ParseError::None;
        }
        case kProtoIcmp: {
            const auto icmp = IcmpView::parse(l4);
            if (!icmp) return icmp.error();
            pkt.icmp = icmp.value();
            return ParseError::None;
        }
        default:
            return ParseError::None;  // valid IPv4, protocol we don't parse yet
    }
}

}  // namespace

Packet decode_ethernet(ByteView frame, const DecodeOptions& opt) noexcept {
    Packet pkt;
    const auto eth = EthernetView::parse(frame);
    if (!eth) {
        pkt.error = eth.error();
        return pkt;
    }
    pkt.eth = eth.value();
    if (pkt.eth->ethertype() != kEthertypeIpv4) {
        pkt.error = ParseError::UnsupportedEthertype;
        return pkt;
    }

    const auto ip = Ipv4View::parse(pkt.eth->payload());
    if (!ip) {
        pkt.error = ip.error();
        return pkt;
    }
    pkt.ipv4 = ip.value();
    const Ipv4View& v = *pkt.ipv4;

    // A header that claims more bytes than were on the wire is lying.
    // Fewer bytes *captured* than claimed is just snaplen at work.
    if (opt.wire_len != 0 && pkt.eth->header_len() + v.total_len() > opt.wire_len) {
        pkt.error = ParseError::BadIpTotalLength;
        return pkt;
    }
    pkt.ip_truncated = !v.captured_all();
    if (opt.verify_checksums) {
        // The IPv4 header checksum is always computed in software, so it is
        // checkable even when L4 checksums are offloaded.
        pkt.ip_checksum =
            internet_checksum(v.header()) == 0 ? ChecksumStatus::Good : ChecksumStatus::Bad;
    }
    pkt.error = decode_transport(v, opt, pkt);
    return pkt;
}

const char* to_string(ChecksumStatus s) noexcept {
    switch (s) {
        case ChecksumStatus::NotChecked:
            return "unchecked";
        case ChecksumStatus::Good:
            return "ok";
        case ChecksumStatus::Bad:
            return "bad";
        case ChecksumStatus::Offloaded:
            return "offload";
        case ChecksumStatus::Unverifiable:
            return "partial";
        case ChecksumStatus::Absent:
            return "none";
    }
    return "unknown";
}

}  // namespace netguard
