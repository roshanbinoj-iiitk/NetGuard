#!/usr/bin/env bash
# Run the decode benchmarks 5 times pinned to one CPU core and print the
# median packets/second per core for each benchmark.
#   scripts/bench.sh BUILD_DIR [CPU]       (build with -DNETGUARD_BENCH=ON, Release)
set -euo pipefail
BUILD="${1:?usage: scripts/bench.sh BUILD_DIR [CPU]}"
CPU="${2:-2}"
out="$(mktemp)"
taskset -c "$CPU" "$BUILD/bench/bench_decode" \
    --benchmark_repetitions=5 --benchmark_min_time=2s \
    --benchmark_out="$out" --benchmark_out_format=json >/dev/null
python3 - "$out" <<'PY'
import json, statistics, sys
d = json.load(open(sys.argv[1]))
runs = {}
for b in d["benchmarks"]:
    if b.get("run_type") == "iteration":
        runs.setdefault(b["run_name"], []).append(b["items_per_second"])
ctx = d["context"]
print(f"host: {ctx.get('host_name')}  cpus: {ctx['num_cpus']} @ {ctx['mhz_per_cpu']} MHz  "
      f"build: {ctx.get('library_build_type')}  date: {ctx['date']}")
print(f"{'benchmark':<18} {'median Mpps':>12} {'min':>8} {'max':>8}   runs (Mpps)")
for name, v in runs.items():
    print(f"{name:<18} {statistics.median(v)/1e6:>12.2f} {min(v)/1e6:>8.2f} {max(v)/1e6:>8.2f}   "
          + " ".join(f"{x/1e6:.2f}" for x in v))
PY
echo "raw JSON: $out"
