#pragma once

#include <cstdint>
#include <string>

#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

namespace netguard {

/// "1731220000.123456" (micro) or "1731220000.123456789" (nano).
std::string format_timestamp(std::uint32_t sec, std::uint32_t frac, TimestampResolution res);

/// Dotted quad from a host-order address: 0x0a0a0102 -> "10.10.1.2".
std::string format_ipv4(std::uint32_t addr);

/// tcpdump-style flag string: SYN -> "S", SYN|ACK -> "S.", none -> "none".
std::string format_tcp_flags(std::uint8_t flags);

/// One output line (no trailing newline), e.g.
/// "1731220000.123456 IPv4 TCP 10.10.1.2:51234 -> 10.10.2.2:80 [S] len=74 payload=0"
///
/// Week-2 additions appear only when they apply, so week-1 lines are unchanged:
///   frag=<offset>[+]   before len, for any IPv4 fragment (+ = more fragments follow)
///   vlan=<id>[,<id>]   VLAN tags (in the frame, or stripped by the kernel)
///   ipopts=<bytes>     IPv4 options present
///   ip-trunc           datagram longer than what was captured (snaplen)
///   ipcsum=<s> l4csum=<s>  with checksum verification on: ok|bad|offload|partial|none
std::string format_packet_line(const PacketMeta& meta, const Packet& pkt);

}  // namespace netguard
