# Week 2 benchmark: decode throughput

**Median: 19.74 Mpps per core for `decode`** (≈ 50.7 ns per packet).

| Benchmark | Median Mpps/core | ns/packet | Runs (Mpps) |
|---|---:|---:|---|
| `decode` | **19.74** | 50.7 | 19.74 19.74 19.75 19.71 19.72 |
| `decode+checksums` | 13.68 | 73.1 | 13.69 13.68 13.68 13.68 13.68 |
| `decode+format` | 1.55 | 645 | 1.54 1.54 1.55 1.55 1.55 |

## What is measured

`bench/bench_decode.cpp`: every frame of `tests/data/*.pcap` (45 frames, 46 to
1518 bytes: ICMP, a full TCP/HTTP conversation, UDP, VLAN + IPv4 options +
fragments, tagged ARP) is copied into memory first, then cycled round-robin.
Disk and capture costs are excluded - this is the parser alone.

* `decode` - `decode_ethernet()` with `wire_len` set: VLAN walk, header views,
  length validation, payload length.
* `decode+checksums` - the same with IPv4 + TCP/UDP checksum verification
  (it reads every payload byte of TCP/UDP packets, hence ~45 % slower).
* `decode+format` - decode, then build the text line. ~10x slower than
  decoding: `std::string` building and `std::to_string` dominate. Output
  formatting, not parsing, is the bottleneck for `netguard-cli`.

## Method

* 5 repetitions, each at least 2 s (`--benchmark_repetitions=5
  --benchmark_min_time=2s`), median reported; single thread pinned to CPU 2
  (a performance core) with `taskset -c 2`.
* `scripts/bench.sh build-bench 2`, Release build (`-O2`), no sanitizers.
* Spread between runs was < 0.3 % for every benchmark.

## Environment

| | |
|---|---|
| CPU | 12th Gen Intel Core i5-12500H (4 P-cores + 8 E-cores, 16 threads) |
| Governor | `powersave` (CPU frequency scaling on; Google Benchmark warns) |
| Compiler | GCC 16.2.1, `-O2` (CMake Release) |
| Library | Google Benchmark 1.9.1 (FetchContent) |
| Date | 2026-12-01, commit `24a345c` code |

Reproduce:

```sh
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DNETGUARD_BENCH=ON -DNETGUARD_BUILD_TESTS=OFF
cmake --build build-bench --target bench_decode
scripts/bench.sh build-bench 2
```
