// Packets/second for the decode path, on packets preloaded into memory so
// that disk and capture costs are excluded: this measures the parser alone.
//
// The workload is every frame of tests/data/*.pcap (ICMP, a full TCP/HTTP
// conversation, UDP, VLAN + IP options + fragments, ARP): 54 frames, 14 to
// 1518 bytes, cycled round-robin.
#include <benchmark/benchmark.h>

#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "netguard/format.hpp"
#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

namespace {

struct Preloaded {
    std::vector<std::vector<std::uint8_t>> frames;
    std::vector<netguard::PacketMeta> metas;
};

const Preloaded& packets() {
    static const Preloaded p = [] {
        Preloaded out;
        for (const char* name : {"icmp.pcap", "tcp_http.pcap", "udp.pcap", "edge.pcap"}) {
            std::string err;
            auto src =
                netguard::PcapSource::open(std::string(NETGUARD_TEST_DATA_DIR) + "/" + name, err);
            if (!src) std::abort();
            netguard::Frame f;
            while (src->next(f) == netguard::PacketSource::Status::Packet) {
                out.frames.emplace_back(f.data().data(), f.data().data() + f.data().size());
                out.metas.push_back(f.meta());
            }
        }
        return out;
    }();
    return p;
}

template <bool kVerify>
void BM_Decode(benchmark::State& state) {
    const Preloaded& p = packets();
    netguard::DecodeOptions opt;
    opt.verify_checksums = kVerify;
    std::size_t i = 0;
    for (auto _ : state) {
        const auto& f = p.frames[i];
        opt.wire_len = p.metas[i].wire_len;
        netguard::Packet pkt =
            netguard::decode_ethernet(netguard::ByteView(f.data(), f.size()), opt);
        benchmark::DoNotOptimize(pkt);
        if (++i == p.frames.size()) i = 0;
    }
    state.SetItemsProcessed(state.iterations());
}

void BM_DecodeAndFormat(benchmark::State& state) {
    const Preloaded& p = packets();
    std::size_t i = 0;
    for (auto _ : state) {
        const auto& f = p.frames[i];
        netguard::DecodeOptions opt;
        opt.wire_len = p.metas[i].wire_len;
        std::string line = netguard::format_packet_line(
            p.metas[i], netguard::decode_ethernet(netguard::ByteView(f.data(), f.size()), opt));
        benchmark::DoNotOptimize(line);
        if (++i == p.frames.size()) i = 0;
    }
    state.SetItemsProcessed(state.iterations());
}

}  // namespace

BENCHMARK_TEMPLATE(BM_Decode, false)->Name("decode");
BENCHMARK_TEMPLATE(BM_Decode, true)->Name("decode+checksums");
BENCHMARK(BM_DecodeAndFormat)->Name("decode+format");

BENCHMARK_MAIN();
