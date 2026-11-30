#pragma once

// Live capture with AF_PACKET + TPACKET_V3 (see docs: Linux PACKET_MMAP).
//
// The kernel and this process share a ring of fixed-size *blocks* mapped with
// mmap(). The kernel fills a block with many packets, then flips the block's
// status to TP_STATUS_USER ("yours now"). We read every packet in place -
// zero copies - and flip it back to TP_STATUS_KERNEL when done. poll() sleeps
// until a block is ready.
//
// Ownership: a block is handed back only when the cursor leaves it, and the
// PacketSource base class only lets the cursor move when no Frame is alive.
// Under AddressSanitizer, a handed-back block is additionally *poisoned*, so
// a stray ByteView that escaped its Frame is reported on first use.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "netguard/byte_view.hpp"
#include "netguard/packet_source.hpp"

namespace netguard {

/// Walks the packets inside one TPACKET_V3 block. Separate from the socket so
/// it can be unit-tested and fuzzed on synthetic blocks. All kernel-provided
/// offsets are validated against the block bounds before use.
class TPacketV3Block {
public:
    enum class Next : std::uint8_t { Packet, End, Corrupt };

    explicit TPacketV3Block(ByteView block) noexcept;

    [[nodiscard]] std::uint32_t num_packets() const noexcept { return num_packets_; }
    Next next(PacketMeta& meta, ByteView& data) noexcept;
    [[nodiscard]] const char* corruption() const noexcept { return corruption_; }

private:
    Next corrupt(const char* why) noexcept;

    ByteView block_;
    std::uint32_t num_packets_ = 0;
    std::uint32_t remaining_ = 0;
    std::size_t offset_ = 0;
    const char* corruption_ = nullptr;
};

class AFPacketSource final : public PacketSource {
public:
    struct Options {
        std::string interface;
        std::uint32_t block_size = 1U << 20U;  ///< bytes; power-of-two multiple of the page size
        std::uint32_t block_count = 16;
        std::uint32_t frame_size = 2048;      ///< only used by the kernel for sizing
        std::uint32_t block_timeout_ms = 10;  ///< kernel hands over a partly-full block after this
        int poll_timeout_ms = 200;            ///< next() returns Timeout after this
        bool promiscuous = true;
    };

    struct Stats {
        std::uint64_t packets = 0;  ///< seen by the kernel for this socket
        std::uint64_t drops = 0;    ///< dropped because the ring was full
    };

    /// nullptr + `error` on failure (no permission, no such interface, ...).
    static std::unique_ptr<AFPacketSource> open(const Options& options, std::string& error);
    ~AFPacketSource() override;
    AFPacketSource(const AFPacketSource&) = delete;
    AFPacketSource& operator=(const AFPacketSource&) = delete;
    AFPacketSource(AFPacketSource&&) = delete;
    AFPacketSource& operator=(AFPacketSource&&) = delete;

    /// Cumulative counters from the kernel (PACKET_STATISTICS).
    Stats stats();

protected:
    Status fetch(PacketMeta& meta, ByteView& data) override;

private:
    AFPacketSource() = default;
    [[nodiscard]] std::uint8_t* block_ptr(std::size_t i) const noexcept;
    void release_current_block() noexcept;

    int fd_ = -1;
    std::uint8_t* ring_ = nullptr;
    std::size_t ring_size_ = 0;
    Options opt_;
    std::size_t current_ = 0;  ///< index of the block we are reading or waiting for
    bool own_block_ = false;   ///< we hold `current_` (status was TP_STATUS_USER)
    std::unique_ptr<TPacketV3Block> walker_;
    Stats totals_;
};

}  // namespace netguard
