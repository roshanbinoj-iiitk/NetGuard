#pragma once

// The Internet checksum (RFC 1071): the 16-bit one's-complement of the
// one's-complement sum of the data taken as big-endian 16-bit words.
//
// Verifying is simpler than computing: sum the data *including* the checksum
// field. A correct packet sums to 0xFFFF, so the folded, complemented result
// is 0.

#include <cstdint>

#include "netguard/byte_view.hpp"

namespace netguard {

/// Add `bytes` to a running (unfolded) sum. An odd trailing byte is padded
/// with a zero byte, as RFC 1071 specifies.
std::uint64_t checksum_add(std::uint64_t sum, ByteView bytes) noexcept;

/// Fold the carries back into 16 bits and complement.
std::uint16_t checksum_finish(std::uint64_t sum) noexcept;

/// checksum_finish(checksum_add(0, bytes)). 0 means "valid" when `bytes`
/// includes its own checksum field (e.g. a whole IPv4 header).
std::uint16_t internet_checksum(ByteView bytes) noexcept;

/// TCP/UDP checksum over the IPv4 pseudo-header (src, dst, zero, protocol,
/// length) plus `segment`. 0 means valid when `segment` contains the checksum.
std::uint16_t ipv4_l4_checksum(std::uint32_t src, std::uint32_t dst, std::uint8_t protocol,
                               ByteView segment) noexcept;

}  // namespace netguard
