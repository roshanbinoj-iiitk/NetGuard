// netguard-cli: print one line per packet, from a pcap file or a live interface.
#include <csignal>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "netguard/af_packet_source.hpp"
#include "netguard/format.hpp"
#include "netguard/packet.hpp"
#include "netguard/packet_source.hpp"

namespace {

// Set by SIGINT/SIGTERM. A signal handler may only touch a global of this type.
volatile std::sig_atomic_t g_stop = 0;  // NOLINT(*-avoid-non-const-global-variables)

void on_signal(int /*signo*/) {
    g_stop = 1;
}

void usage(std::ostream& os) {
    os << "usage: netguard-cli (--pcap FILE | --interface IFACE) [options]\n"
          "\n"
          "  --pcap FILE          read a classic pcap file (linktype 1)\n"
          "  --interface IFACE    capture live with AF_PACKET/TPACKET_V3 (needs CAP_NET_RAW)\n"
          "  --count N            stop after N packets\n"
          "  --verify-checksums   check IPv4/TCP/UDP checksums (adds ipcsum=/l4csum=)\n"
          "  --no-promisc         live: don't put the interface in promiscuous mode\n"
          "\n"
          "Prints one line per packet:\n"
          "  <ts> IPv4 TCP <src>:<port> -> <dst>:<port> [<flags>] len=<wire bytes> "
          "payload=<data bytes>\n";
}

struct Args {
    std::string pcap;
    std::string interface;
    std::uint64_t count = 0;  // 0 = unlimited
    bool verify = false;
    bool promisc = true;
};

bool parse_args(const std::vector<std::string>& args, Args& out) {
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args.at(i);
        const bool has_value = i + 1 < args.size();
        if (a == "--pcap" && has_value) {
            out.pcap = args.at(++i);
        } else if (a == "--interface" && has_value) {
            out.interface = args.at(++i);
        } else if (a == "--count" && has_value) {
            try {
                out.count = std::stoull(args.at(++i));
            } catch (const std::exception&) {
                return false;
            }
        } else if (a == "--verify-checksums") {
            out.verify = true;
        } else if (a == "--no-promisc") {
            out.promisc = false;
        } else {
            return false;
        }
    }
    return out.pcap.empty() != out.interface.empty();  // exactly one source
}

}  // namespace

int main(int argc, char** argv) {
    std::ios::sync_with_stdio(false);
    const std::vector<std::string> args(argv + 1, argv + argc);  // NOLINT(*-pointer-arithmetic)
    if (args.size() == 1 && (args.at(0) == "-h" || args.at(0) == "--help")) {
        usage(std::cout);
        return 0;
    }
    Args opt;
    if (!parse_args(args, opt)) {
        usage(std::cerr);
        return 2;
    }

    std::string error;
    std::unique_ptr<netguard::PacketSource> source;
    netguard::AFPacketSource* live = nullptr;
    if (!opt.pcap.empty()) {
        source = netguard::PcapSource::open(opt.pcap, error);
    } else {
        netguard::AFPacketSource::Options o;
        o.interface = opt.interface;
        o.promiscuous = opt.promisc;
        auto af = netguard::AFPacketSource::open(o, error);
        live = af.get();
        source = std::move(af);
    }
    const std::string& what = opt.pcap.empty() ? opt.interface : opt.pcap;
    if (!source) {
        std::cerr << "netguard-cli: " << what << ": " << error << '\n';
        return 1;
    }

    // No SA_RESTART: a signal interrupts poll() so we notice it promptly.
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    int rc = 0;
    std::uint64_t seen = 0;
    netguard::Frame frame;
    while (g_stop == 0 && (opt.count == 0 || seen < opt.count)) {
        const auto status = source->next(frame);
        if (status == netguard::PacketSource::Status::Timeout) {
            std::cout.flush();
            continue;
        }
        if (status == netguard::PacketSource::Status::End) break;
        if (status == netguard::PacketSource::Status::Error) {
            std::cerr << "netguard-cli: " << what << ": " << source->error() << '\n';
            rc = 1;
            break;
        }
        netguard::DecodeOptions d;
        d.verify_checksums = opt.verify;
        d.checksum_offloaded = frame.meta().checksum_offloaded;
        d.wire_len = frame.meta().wire_len;
        std::cout << netguard::format_packet_line(frame.meta(),
                                                  netguard::decode_ethernet(frame.data(), d))
                  << '\n';
        if (live != nullptr) std::cout.flush();  // live: show packets as they arrive
        ++seen;
    }
    frame.release();  // hand the last packet back before the source goes away

    if (live != nullptr) {
        const auto st = live->stats();
        std::cerr << "netguard-cli: " << seen << " packets printed, " << st.packets
                  << " received by filter, " << st.drops << " dropped by kernel\n";
    }
    return rc;
}
