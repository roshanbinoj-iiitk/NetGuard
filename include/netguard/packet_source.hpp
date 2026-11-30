#pragma once

// A uniform way to pull packets from anywhere: a pcap file, a live
// interface, (later) a replay buffer.
//
// Ownership rule: a packet's bytes belong to the source (a file buffer or a
// kernel ring block). The caller gets a *lease* on them - a Frame - and must
// give it back before asking for the next packet. That rule is enforced:
//
//   * Frame is move-only; destroying or resetting it returns the lease.
//   * next() refuses to advance while any Frame from this source is alive,
//     because advancing may hand the bytes back to the kernel.
//   * Destroying a source while a Frame is alive aborts the program instead
//     of leaving that Frame pointing at freed memory.
//
// ByteViews and header views taken from a Frame are only valid while that
// Frame is alive.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "netguard/byte_view.hpp"
#include "netguard/pcap.hpp"

namespace netguard {

/// Facts about a packet that are not in its bytes.
struct PacketMeta {
    std::uint32_t ts_sec = 0;
    std::uint32_t ts_frac = 0;  ///< micro- or nanoseconds, see `resolution`
    TimestampResolution resolution = TimestampResolution::Micro;
    std::uint32_t caplen = 0;    ///< bytes captured (= data().size())
    std::uint32_t wire_len = 0;  ///< bytes the packet had on the wire
    /// Live capture only: the kernel has not filled in the L4 checksum yet
    /// (it will be done by the NIC or not at all - checksum offload).
    bool checksum_offloaded = false;
    /// Live capture only: a VLAN tag that the kernel/NIC removed from the
    /// frame and reported out of band (VLAN offload). 12-bit VLAN ID.
    std::optional<std::uint16_t> stripped_vlan;
};

class PacketSource;

/// A lease on one packet's bytes. Move-only. See the file comment.
class Frame {
public:
    Frame() noexcept = default;
    ~Frame() { release(); }
    Frame(Frame&& other) noexcept { *this = std::move(other); }
    Frame& operator=(Frame&& other) noexcept;
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;

    explicit operator bool() const noexcept { return owner_ != nullptr; }
    [[nodiscard]] const PacketMeta& meta() const noexcept { return meta_; }
    [[nodiscard]] ByteView data() const noexcept { return data_; }

    /// Give the bytes back now. The Frame becomes empty.
    void release() noexcept;

private:
    friend class PacketSource;
    Frame(PacketSource* owner, const PacketMeta& meta, ByteView data) noexcept
        : owner_(owner), meta_(meta), data_(data) {}

    PacketSource* owner_ = nullptr;
    PacketMeta meta_;
    ByteView data_;
};

class PacketSource {
public:
    enum class Status : std::uint8_t {
        Packet,   ///< `out` now holds a packet
        Timeout,  ///< live source: nothing arrived in time; call again
        End,      ///< file source: no more packets
        Error,    ///< see error(); the source is unusable
    };

    PacketSource() = default;
    virtual ~PacketSource();
    PacketSource(const PacketSource&) = delete;
    PacketSource& operator=(const PacketSource&) = delete;
    PacketSource(PacketSource&&) = delete;
    PacketSource& operator=(PacketSource&&) = delete;

    /// Release whatever `out` held, then fetch the next packet into it.
    Status next(Frame& out);

    [[nodiscard]] const std::string& error() const noexcept { return error_; }
    [[nodiscard]] int live_frames() const noexcept { return live_frames_; }

protected:
    /// Implementations fill in the next packet. They may recycle the bytes
    /// of earlier packets: next() guarantees no Frame is alive when called.
    virtual Status fetch(PacketMeta& meta, ByteView& data) = 0;
    Status fail(std::string message);

private:
    friend class Frame;
    void return_frame() noexcept { --live_frames_; }

    int live_frames_ = 0;
    std::string error_;
};

/// PacketSource over a classic pcap file (adapts the week-1 PcapReader).
class PcapSource final : public PacketSource {
public:
    /// nullptr + `error` on failure (missing file, bad magic, linktype != 1...).
    static std::unique_ptr<PcapSource> open(const std::string& path, std::string& error);
    static std::unique_ptr<PcapSource> from_bytes(std::vector<std::uint8_t> bytes,
                                                  std::string& error);

    [[nodiscard]] const PcapFileHeader& header() const noexcept { return reader_.header(); }

protected:
    Status fetch(PacketMeta& meta, ByteView& data) override;

private:
    PcapSource() = default;
    PcapReader reader_;
};

}  // namespace netguard
