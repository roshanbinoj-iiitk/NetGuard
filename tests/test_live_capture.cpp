// Real AF_PACKET capture without root: each test forks a child that enters a
// private user + network namespace (where it is "root" over a brand-new,
// empty network stack), brings `lo` up, sends traffic and captures it.
// If the kernel forbids unprivileged user namespaces, the test is skipped.
#include <arpa/inet.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <functional>
#include <string>

#include "netguard/af_packet_source.hpp"
#include "netguard/format.hpp"
#include "netguard/packet.hpp"

using namespace netguard;

namespace {

constexpr int kSkip = 77;

bool write_file(const char* path, const std::string& text) {
    const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    ::close(fd);
    return ok;
}

// In the child: become root of a fresh user+net namespace and bring lo up.
bool enter_sandbox() {
    const uid_t uid = ::getuid();
    const gid_t gid = ::getgid();
    if (::unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return false;
    if (!write_file("/proc/self/setgroups", "deny")) return false;
    if (!write_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1")) return false;
    if (!write_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1")) return false;
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
    const bool up = ::ioctl(s, SIOCGIFFLAGS, &ifr) == 0 &&
                    (ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP),
                     ::ioctl(s, SIOCSIFFLAGS, &ifr) == 0);
    ::close(s);
    return up;
}

void send_udp(const char* payload) {
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(9999);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::sendto(s, payload, std::strlen(payload), 0, reinterpret_cast<sockaddr*>(&to),
             sizeof to);  // NOLINT
    ::close(s);
}

struct ChildResult {
    int exit_code = -1;
    std::string output;  // the child's stderr
};

// Run `body` in a forked child with stderr captured. body returns the exit code.
ChildResult run_child(const std::function<int()>& body) {
    int pipefd[2];
    if (::pipe(pipefd) != 0) return {};
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::close(pipefd[0]);
        ::dup2(pipefd[1], 2);
        ::_exit(enter_sandbox() ? body() : kSkip);
    }
    ::close(pipefd[1]);
    ChildResult r;
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::read(pipefd[0], buf, sizeof buf)) > 0)
        r.output.append(buf, static_cast<std::size_t>(n));
    ::close(pipefd[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    r.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    return r;
}

std::unique_ptr<AFPacketSource> open_lo() {
    AFPacketSource::Options o;
    o.interface = "lo";
    o.block_size = 1U << 16U;
    o.block_count = 4;
    o.poll_timeout_ms = 100;
    std::string err;
    auto src = AFPacketSource::open(o, err);
    if (!src) std::fprintf(stderr, "open failed: %s\n", err.c_str());
    return src;
}

}  // namespace

TEST(LiveCapture, SeesUdpSentOnLoopback) {
    const ChildResult r = run_child([] {
        auto src = open_lo();
        if (!src) return 1;
        send_udp("netguard-live");
        Frame f;
        for (int i = 0; i < 50; ++i) {  // up to ~5 s
            const auto s = src->next(f);
            if (s == PacketSource::Status::Error) {
                std::fprintf(stderr, "%s\n", src->error().c_str());
                return 1;
            }
            if (s != PacketSource::Status::Packet) continue;
            DecodeOptions opt;
            opt.verify_checksums = true;
            opt.checksum_offloaded = f.meta().checksum_offloaded;
            const std::string line = format_packet_line(f.meta(), decode_ethernet(f.data(), opt));
            std::fprintf(stderr, "%s\n", line.c_str());
            if (line.find("IPv4 UDP 127.0.0.1:") != std::string::npos &&
                line.find("-> 127.0.0.1:9999 len=55 payload=13") != std::string::npos) {
                return 0;
            }
        }
        return 2;
    });
    if (r.exit_code == kSkip) GTEST_SKIP() << "unprivileged user namespaces are disabled here";
    EXPECT_EQ(r.exit_code, 0) << r.output;
}

TEST(LiveCapture, BadInterfaceIsAClearError) {
    const ChildResult r = run_child([] {
        AFPacketSource::Options o;
        o.interface = "does-not-exist0";
        std::string err;
        const auto src = AFPacketSource::open(o, err);
        std::fprintf(stderr, "%s\n", err.c_str());
        return src ? 1 : 0;
    });
    if (r.exit_code == kSkip) GTEST_SKIP();
    EXPECT_EQ(r.exit_code, 0);
    EXPECT_NE(r.output.find("no such interface"), std::string::npos);
}

#if defined(__SANITIZE_ADDRESS__)
#define NETGUARD_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define NETGUARD_ASAN 1
#endif
#endif

#ifdef NETGUARD_ASAN
TEST(LiveCapture, ViewThatOutlivesItsBlockIsCaughtByAsan) {
    const ChildResult r = run_child([] {
        auto src = open_lo();
        if (!src) return 1;
        send_udp("x");
        Frame f;
        ByteView escaped;  // the bug: a view kept after its Frame is gone
        for (int i = 0; i < 50 && escaped.empty(); ++i) {
            if (src->next(f) == PacketSource::Status::Packet) escaped = f.data();
        }
        if (escaped.empty()) return 2;
        f.release();
        // Drain until the cursor leaves the block: it goes back to the kernel
        // and gets poisoned.
        for (int i = 0; i < 5; ++i) (void)src->next(f);
        f.release();
        volatile std::uint8_t b = escaped.u8(0).value_or(0);  // must be reported
        (void)b;
        return 3;  // reaching here means the dangling read went unnoticed
    });
    if (r.exit_code == kSkip) GTEST_SKIP();
    EXPECT_NE(r.exit_code, 3) << "stale view was not detected";
    EXPECT_NE(r.output.find("use-after-poison"), std::string::npos) << r.output;
}
#endif
