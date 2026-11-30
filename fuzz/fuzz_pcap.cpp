// libFuzzer harness: arbitrary bytes as a whole pcap file, read through
// PcapSource and decoded packet by packet (the netguard-cli --pcap path).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "netguard/format.hpp"
#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace netguard;
    std::string error;
    auto src = PcapSource::from_bytes(std::vector<std::uint8_t>(data, data + size), error);
    if (!src) return 0;
    Frame f;
    for (int i = 0; i < 10000 && src->next(f) == PacketSource::Status::Packet; ++i) {
        DecodeOptions opt;
        opt.verify_checksums = true;
        opt.wire_len = f.meta().wire_len;
        (void)format_packet_line(f.meta(), decode_ethernet(f.data(), opt));
    }
    return 0;
}
