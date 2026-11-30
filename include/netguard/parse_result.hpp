#pragma once

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <utility>

namespace netguard {

/// Every way parsing a packet can stop. A packet with an error is still a
/// result, never a crash: the layers decoded before the problem stay usable.
enum class ParseError : std::uint8_t {
    None,
    TruncatedEthernet,     ///< fewer than 14 bytes
    TruncatedVlan,         ///< a VLAN tag (0x8100/0x88a8) is cut off
    UnsupportedEthertype,  ///< not IPv4 (ARP, IPv6, ...): out of scope, not malformed
    TruncatedIpv4,         ///< < 20 bytes, or IP options cut off
    BadIpVersion,          ///< version nibble != 4
    BadIpHeaderLength,     ///< IHL < 5, or total length < header length
    BadIpTotalLength,      ///< total length claims more bytes than were on the wire
    TruncatedTcp,          ///< < 20 bytes, or TCP options cut off
    BadTcpHeaderLength,    ///< data offset < 5, or larger than the IP payload
    TruncatedUdp,          ///< < 8 bytes
    BadUdpLength,          ///< UDP length field < 8
    TruncatedIcmp,         ///< < 4 bytes (type, code, checksum)
};

/// Short machine-friendly name, e.g. "truncated-ipv4".
const char* to_string(ParseError e) noexcept;

/// Either a parsed T or the ParseError that stopped parsing (C++17 has no
/// std::expected). Implicitly built from either, so parsers can simply
/// `return ParseError::TruncatedTcp;` or `return TcpView(...);`.
///
///   auto tcp = TcpView::parse(bytes);
///   if (!tcp) return tcp.error();
///   use(tcp.value());
template <typename T>
class [[nodiscard]] ParseResult {
public:
    ParseResult(T value) noexcept
        : value_(std::move(value)) {}  // NOLINT(google-explicit-constructor)
    ParseResult(ParseError error) noexcept
        : error_(error) {}  // NOLINT(google-explicit-constructor)

    [[nodiscard]] bool ok() const noexcept { return value_.has_value(); }
    explicit operator bool() const noexcept { return ok(); }

    /// ParseError::None when ok().
    [[nodiscard]] ParseError error() const noexcept { return error_; }

    /// The parsed value. Calling this on an error is a programming bug, so it
    /// aborts loudly instead of returning garbage.
    [[nodiscard]] const T& value() const noexcept {
        if (!value_) std::abort();
        return *value_;
    }

private:
    std::optional<T> value_;
    ParseError error_ = ParseError::None;
};

}  // namespace netguard
