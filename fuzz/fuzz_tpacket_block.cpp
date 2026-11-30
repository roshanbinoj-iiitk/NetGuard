// libFuzzer harness: arbitrary bytes as a TPACKET_V3 ring block. The kernel
// is trusted, but the walker validates every offset anyway - prove it.
#include <cstddef>
#include <cstdint>

#include "netguard/af_packet_source.hpp"
#include "netguard/packet.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace netguard;
    TPacketV3Block block(ByteView(data, size));
    PacketMeta meta;
    ByteView bytes;
    for (int i = 0; i < 100000 && block.next(meta, bytes) == TPacketV3Block::Next::Packet; ++i) {
        (void)decode_ethernet(bytes);
    }
    return 0;
}
