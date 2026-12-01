# NetGuard
NetGuard is a C++17 Linux network security engine that captures packets, tracks connections, enforces firewall rules inline, and detects scans and floods.

## Status

* **Week 1** - read a pcap and describe every packet, matching `tcpdump -nn`.
* **Week 2** - hardened zero-copy parser (header views, `ParseResult`, VLAN,
  IPv4 options, fragments, checksums), a `PacketSource` abstraction and live
  capture with `AF_PACKET` + `TPACKET_V3`; fuzzed (889 M inputs, clean -
  `docs/fuzz/week02.md`) and benchmarked (19.7 Mpps/core decode - `docs/bench/week02.md`).

```
$ sudo ip netns exec fw ./build/netguard-cli --interface veth-fc
1796059492.830330 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 type=8 code=0 len=142 vlan=100 ipopts=40
1796059492.834698 IPv4 ICMP 10.10.100.2 -> 10.10.100.1 type=8 code=0 frag=0+ len=1518 vlan=100
...
```

### Week 1 output

```
$ netguard-cli --pcap tests/data/tcp_http.pcap
1794294552.298690 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [S] len=74 payload=0
1794294552.298724 IPv4 TCP 10.10.2.2:80 -> 10.10.1.2:35686 [S.] len=74 payload=0
1794294552.298741 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [.] len=66 payload=0
1794294552.298836 IPv4 TCP 10.10.1.2:35686 -> 10.10.2.2:80 [P.] len=139 payload=73
...
```

## Build and test

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

Requires CMake >= 3.16, a C++17 compiler (gcc or clang) and GoogleTest (system
package, or downloaded automatically). If `tcpdump` is installed, ctest also runs
`scripts/compare_tcpdump.py`, which checks every packet of every sample against
`tcpdump -nn`.

Useful options: `-DNETGUARD_SANITIZE=ON` (ASan + UBSan), `-DNETGUARD_WERROR=ON`,
`-DNETGUARD_FUZZ=ON` (clang, libFuzzer harnesses in `fuzz/`, run with `scripts/fuzz.sh`),
`-DNETGUARD_BENCH=ON` (Google Benchmark in `bench/`, run with `scripts/bench.sh`).

## Using it

```sh
build/netguard-cli --pcap tests/data/edge.pcap --verify-checksums
sudo ip netns exec fw build/netguard-cli --interface veth-fc --count 20
```

## Layout

| Path | What |
|---|---|
| `include/netguard/` | `ByteView`/`FieldReader` (bounds-checked reads), `ParseResult`, header views (`headers.hpp`), checksums, decoder, `PacketSource`/`Frame`/`PcapSource`, `AFPacketSource`, pcap reader, formatter |
| `src/` | Implementations and `main.cpp` (`netguard-cli`) |
| `tests/` | GoogleTest suite; `tests/data/` holds the three sample captures |
| `lab/` | Network-namespace lab (client <-> fw <-> server) - see `lab/README.md` |
| `fuzz/` | libFuzzer harnesses + seed corpus |
| `bench/` | Google Benchmark decode benchmarks |
| `scripts/` | `compare_tcpdump.py` (diff vs tcpdump), `fuzz.sh`, `bench.sh`, `make_fuzz_corpus.py` |
| `docs/` | Output format, benchmark (`docs/bench/`) and fuzzing (`docs/fuzz/`) records |
