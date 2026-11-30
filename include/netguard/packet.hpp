#pragma once

#include <cstdint>
#include <optional>

#include "netguard/byte_view.hpp"
#include "netguard/headers.hpp"
#include "netguard/parse_result.hpp"

namespace netguard {

/// Outcome of one checksum check.
enum class ChecksumStatus : std::uint8_t {
    NotChecked,  ///< verification is off, or the layer is absent
    Good,
    Bad,
    Offloaded,     ///< the kernel says the NIC fills it in later (TP_STATUS_CSUMNOTREADY)
    Unverifiable,  ///< not all covered bytes were captured, or it is a fragment
    Absent,        ///< UDP checksum 0 = sender chose not to use one
};

const char* to_string(ChecksumStatus s) noexcept;

/// Knobs and capture facts the decoder needs beyond the bytes themselves.
struct DecodeOptions {
    bool verify_checksums = false;
    /// Capture metadata: the kernel had not computed the L4 checksum yet
    /// (checksum offload). Verifying it would only produce false alarms.
    bool checksum_offloaded = false;
    /// Bytes on the wire (pcap orig_len / tp_len), 0 if unknown. Lets the
    /// decoder tell "header lies about its length" from "snaplen cut it".
    std::uint32_t wire_len = 0;
};

/// Everything learned about one frame. Holds *views* into the frame bytes,
/// so a Packet must not outlive the Frame it was decoded from.
struct Packet {
    std::optional<EthernetView> eth;
    std::optional<Ipv4View> ipv4;
    std::optional<TcpView> tcp;
    std::optional<UdpView> udp;
    std::optional<IcmpView> icmp;

    ParseError error = ParseError::None;

    /// Application bytes per the IP/TCP/UDP length fields (what tcpdump
    /// calls "length"). Only meaningful when tcp or udp is set.
    std::uint32_t payload_len = 0;
    /// The IP datagram is longer than what was captured (snaplen).
    bool ip_truncated = false;

    ChecksumStatus ip_checksum = ChecksumStatus::NotChecked;
    ChecksumStatus l4_checksum = ChecksumStatus::NotChecked;
};

/// Decode an Ethernet frame (with up to two VLAN tags) and the
/// IPv4/TCP/UDP/ICMP headers inside it. Never reads outside `frame`, never
/// throws, never allocates.
Packet decode_ethernet(ByteView frame, const DecodeOptions& options = {}) noexcept;

}  // namespace netguard
