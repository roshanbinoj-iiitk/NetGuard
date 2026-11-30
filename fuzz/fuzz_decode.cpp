// libFuzzer harness: arbitrary bytes as one captured Ethernet frame.
// Exercises VLAN walking, every header view, checksums and formatting.
#include <cstddef>
#include <cstdint>

#include "netguard/format.hpp"
#include "netguard/packet.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace netguard;
    // The first byte picks the options so all decode paths get explored.
    std::uint8_t knobs = size > 0 ? data[0] : 0;
    DecodeOptions opt;
    opt.verify_checksums = (knobs & 1U) != 0;
    opt.checksum_offloaded = (knobs & 2U) != 0;
    opt.wire_len = (knobs & 4U) != 0 ? static_cast<std::uint32_t>(size) : 0;
    const ByteView frame(size > 0 ? data + 1 : data, size > 0 ? size - 1 : 0);

    const Packet pkt = decode_ethernet(frame, opt);
    PacketMeta meta;
    meta.caplen = meta.wire_len = static_cast<std::uint32_t>(frame.size());
    if ((knobs & 8U) != 0) meta.stripped_vlan = 42;
    (void)format_packet_line(meta, pkt);
    return 0;
}
