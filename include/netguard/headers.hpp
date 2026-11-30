#pragma once

// Zero-copy, non-owning views over protocol headers.
//
// A view is a ByteView (pointer + length into the captured frame) plus a few
// cached lengths. Fields are decoded on demand straight from the packet bytes
// with bounds-checked big-endian reads; nothing is copied into a struct and
// nothing is cast. Each view has a static parse() that validates everything
// its accessors will later touch, so accessors cannot fail.
//
// LIFETIME: a view points into somebody else's buffer (a pcap file buffer or a
// kernel ring block). It must not outlive that buffer - see Frame in
// packet_source.hpp.

#include <cstddef>
#include <cstdint>

#include "netguard/byte_view.hpp"
#include "netguard/parse_result.hpp"

namespace netguard {

inline constexpr std::uint16_t kEthertypeIpv4 = 0x0800;
inline constexpr std::uint16_t kEthertypeVlan = 0x8100;  ///< IEEE 802.1Q
inline constexpr std::uint16_t kEthertypeQinQ = 0x88a8;  ///< IEEE 802.1ad (outer "service" tag)
inline constexpr std::uint8_t kProtoIcmp = 1;
inline constexpr std::uint8_t kProtoTcp = 6;
inline constexpr std::uint8_t kProtoUdp = 17;

// TCP flag bits (byte 13 of the TCP header).
inline constexpr std::uint8_t kTcpFin = 0x01;
inline constexpr std::uint8_t kTcpSyn = 0x02;
inline constexpr std::uint8_t kTcpRst = 0x04;
inline constexpr std::uint8_t kTcpPsh = 0x08;
inline constexpr std::uint8_t kTcpAck = 0x10;
inline constexpr std::uint8_t kTcpUrg = 0x20;
inline constexpr std::uint8_t kTcpEce = 0x40;
inline constexpr std::uint8_t kTcpCwr = 0x80;

/// Ethernet II, optionally with up to two VLAN tags (802.1Q / 802.1ad QinQ).
///
///   dst MAC(6) src MAC(6) [TPID(2) TCI(2)]{0,2} ethertype(2) payload...
class EthernetView {
public:
    static constexpr std::size_t kMinHeaderLen = 14;
    static constexpr std::size_t kMaxVlanTags = 2;

    static ParseResult<EthernetView> parse(ByteView frame) noexcept;

    [[nodiscard]] ByteView dst_mac() const noexcept { return part(0, 6); }
    [[nodiscard]] ByteView src_mac() const noexcept { return part(6, 6); }
    /// The ethertype after all VLAN tags, i.e. what the payload is.
    [[nodiscard]] std::uint16_t ethertype() const noexcept { return be16(header_len_ - 2U); }
    [[nodiscard]] std::size_t vlan_count() const noexcept { return vlan_count_; }
    /// 12-bit VLAN ID of tag i (0 = outermost). Precondition: i < vlan_count().
    [[nodiscard]] std::uint16_t vlan_id(std::size_t i) const noexcept {
        return static_cast<std::uint16_t>(be16(14 + (4 * i)) & 0x0FFFU);
    }
    [[nodiscard]] std::size_t header_len() const noexcept { return header_len_; }
    [[nodiscard]] ByteView payload() const noexcept {
        return bytes_.from(header_len_).value_or(ByteView{});
    }

private:
    EthernetView(ByteView bytes, std::uint8_t header_len, std::uint8_t vlans) noexcept
        : bytes_(bytes), header_len_(header_len), vlan_count_(vlans) {}
    [[nodiscard]] std::uint16_t be16(std::size_t off) const noexcept {
        return bytes_.be16(off).value_or(0);
    }
    [[nodiscard]] ByteView part(std::size_t off, std::size_t len) const noexcept {
        return bytes_.sub(off, len).value_or(ByteView{});
    }

    ByteView bytes_;
    std::uint8_t header_len_;
    std::uint8_t vlan_count_;
};

/// IPv4 header (RFC 791), including options when IHL > 5.
class Ipv4View {
public:
    static constexpr std::size_t kMinHeaderLen = 20;

    static ParseResult<Ipv4View> parse(ByteView bytes) noexcept;

    [[nodiscard]] std::size_t header_len() const noexcept { return header_len_; }
    [[nodiscard]] std::uint8_t dscp_ecn() const noexcept { return u8(1); }
    [[nodiscard]] std::uint16_t total_len() const noexcept { return be16(2); }
    [[nodiscard]] std::uint16_t id() const noexcept { return be16(4); }
    [[nodiscard]] bool dont_fragment() const noexcept { return (be16(6) & 0x4000U) != 0; }
    [[nodiscard]] bool more_fragments() const noexcept { return (be16(6) & 0x2000U) != 0; }
    /// Fragment offset in bytes (the header stores it in 8-byte units).
    [[nodiscard]] std::uint32_t frag_offset() const noexcept { return (be16(6) & 0x1FFFU) * 8U; }
    /// Part of a fragmented datagram (first, middle or last piece).
    [[nodiscard]] bool is_fragment() const noexcept {
        return more_fragments() || frag_offset() != 0;
    }
    [[nodiscard]] std::uint8_t ttl() const noexcept { return u8(8); }
    [[nodiscard]] std::uint8_t protocol() const noexcept { return u8(9); }
    [[nodiscard]] std::uint16_t checksum() const noexcept { return be16(10); }
    [[nodiscard]] std::uint32_t src() const noexcept { return bytes_.be32(12).value_or(0); }
    [[nodiscard]] std::uint32_t dst() const noexcept { return bytes_.be32(16).value_or(0); }

    /// The whole header (20 bytes + options); what the IP checksum covers.
    [[nodiscard]] ByteView header() const noexcept {
        return bytes_.sub(0, header_len_).value_or(ByteView{});
    }
    /// IP options (empty when IHL == 5).
    [[nodiscard]] ByteView options() const noexcept {
        return bytes_.sub(kMinHeaderLen, header_len_ - kMinHeaderLen).value_or(ByteView{});
    }
    /// Payload length the header claims: total length - header length.
    [[nodiscard]] std::uint32_t l4_len() const noexcept {
        return total_len() - std::uint32_t{header_len_};
    }
    /// True if every byte the header claims was captured.
    [[nodiscard]] bool captured_all() const noexcept { return bytes_.size() >= total_len(); }
    /// Payload bytes actually present, never past total length - so Ethernet
    /// padding after the datagram is excluded.
    [[nodiscard]] ByteView payload() const noexcept;

private:
    Ipv4View(ByteView bytes, std::uint8_t header_len) noexcept
        : bytes_(bytes), header_len_(header_len) {}
    [[nodiscard]] std::uint8_t u8(std::size_t off) const noexcept {
        return bytes_.u8(off).value_or(0);
    }
    [[nodiscard]] std::uint16_t be16(std::size_t off) const noexcept {
        return bytes_.be16(off).value_or(0);
    }

    ByteView bytes_;
    std::uint8_t header_len_;
};

/// TCP header (RFC 9293), including options when data offset > 5.
class TcpView {
public:
    static constexpr std::size_t kMinHeaderLen = 20;

    static ParseResult<TcpView> parse(ByteView segment) noexcept;

    [[nodiscard]] std::uint16_t src_port() const noexcept { return be16(0); }
    [[nodiscard]] std::uint16_t dst_port() const noexcept { return be16(2); }
    [[nodiscard]] std::uint32_t seq() const noexcept { return bytes_.be32(4).value_or(0); }
    [[nodiscard]] std::uint32_t ack() const noexcept { return bytes_.be32(8).value_or(0); }
    [[nodiscard]] std::size_t header_len() const noexcept { return header_len_; }
    [[nodiscard]] std::uint8_t flags() const noexcept { return bytes_.u8(13).value_or(0); }
    [[nodiscard]] std::uint16_t window() const noexcept { return be16(14); }
    [[nodiscard]] std::uint16_t checksum() const noexcept { return be16(16); }
    [[nodiscard]] ByteView options() const noexcept {
        return bytes_.sub(kMinHeaderLen, header_len_ - kMinHeaderLen).value_or(ByteView{});
    }
    /// The whole captured segment (header + data), what the checksum covers.
    [[nodiscard]] ByteView segment() const noexcept { return bytes_; }

private:
    TcpView(ByteView bytes, std::uint8_t header_len) noexcept
        : bytes_(bytes), header_len_(header_len) {}
    [[nodiscard]] std::uint16_t be16(std::size_t off) const noexcept {
        return bytes_.be16(off).value_or(0);
    }

    ByteView bytes_;
    std::uint8_t header_len_;
};

/// UDP header (RFC 768).
class UdpView {
public:
    static constexpr std::size_t kHeaderLen = 8;

    static ParseResult<UdpView> parse(ByteView datagram) noexcept;

    [[nodiscard]] std::uint16_t src_port() const noexcept { return be16(0); }
    [[nodiscard]] std::uint16_t dst_port() const noexcept { return be16(2); }
    [[nodiscard]] std::uint16_t length() const noexcept { return be16(4); }
    [[nodiscard]] std::uint16_t checksum() const noexcept { return be16(6); }
    [[nodiscard]] ByteView segment() const noexcept { return bytes_; }

private:
    explicit UdpView(ByteView bytes) noexcept : bytes_(bytes) {}
    [[nodiscard]] std::uint16_t be16(std::size_t off) const noexcept {
        return bytes_.be16(off).value_or(0);
    }

    ByteView bytes_;
};

/// ICMP header (RFC 792): type, code, checksum.
class IcmpView {
public:
    static constexpr std::size_t kMinLen = 4;

    static ParseResult<IcmpView> parse(ByteView message) noexcept;

    [[nodiscard]] std::uint8_t type() const noexcept { return bytes_.u8(0).value_or(0); }
    [[nodiscard]] std::uint8_t code() const noexcept { return bytes_.u8(1).value_or(0); }
    [[nodiscard]] std::uint16_t checksum() const noexcept { return bytes_.be16(2).value_or(0); }

private:
    explicit IcmpView(ByteView bytes) noexcept : bytes_(bytes) {}

    ByteView bytes_;
};

}  // namespace netguard
