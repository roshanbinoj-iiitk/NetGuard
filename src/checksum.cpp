#include "netguard/checksum.hpp"

namespace netguard {

std::uint64_t checksum_add(std::uint64_t sum, ByteView bytes) noexcept {
    std::size_t i = 0;
    for (; i + 1 < bytes.size(); i += 2) sum += bytes.be16(i).value_or(0);
    if (i < bytes.size())
        sum += std::uint64_t{bytes.u8(i).value_or(0)} << 8U;  // odd byte, zero-padded
    return sum;
}

std::uint16_t checksum_finish(std::uint64_t sum) noexcept {
    while ((sum >> 16U) != 0) sum = (sum & 0xFFFFU) + (sum >> 16U);  // end-around carry
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

std::uint16_t internet_checksum(ByteView bytes) noexcept {
    return checksum_finish(checksum_add(0, bytes));
}

std::uint16_t ipv4_l4_checksum(std::uint32_t src, std::uint32_t dst, std::uint8_t protocol,
                               ByteView segment) noexcept {
    // Pseudo-header: it ties the segment to its IP addresses, so a packet
    // delivered to the wrong host fails the check.
    std::uint64_t sum = 0;
    sum += src >> 16U;
    sum += src & 0xFFFFU;
    sum += dst >> 16U;
    sum += dst & 0xFFFFU;
    sum += protocol;
    sum += segment.size();
    return checksum_finish(checksum_add(sum, segment));
}

}  // namespace netguard
