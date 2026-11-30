#!/usr/bin/env bash
# Run every libFuzzer harness in parallel for SECONDS (default 60).
#   scripts/fuzz.sh BUILD_DIR [SECONDS] [WORK_DIR]
# Seeds come from fuzz/corpus/<name>; new interesting inputs go to
# WORK_DIR/corpus/<name> (not committed). Crashes land in WORK_DIR as
# crash-<sha1> and make this script exit non-zero.
set -uo pipefail
BUILD="${1:?usage: scripts/fuzz.sh BUILD_DIR [SECONDS] [WORK_DIR]}"
SECS="${2:-60}"
WORK="${3:-$(mktemp -d)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:detect_leaks=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"

pids=()
for h in decode pcap tpacket_block; do
    mkdir -p "$WORK/corpus/$h"
    "$BUILD/fuzz/fuzz_$h" -max_total_time="$SECS" -print_final_stats=1 -print_funcs=0 -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix="$WORK/$h-" "$WORK/corpus/$h" "$ROOT/fuzz/corpus/$h" \
        > "$WORK/$h.log" 2>&1 &
    pids+=($!)
done
rc=0
for i in "${!pids[@]}"; do wait "${pids[$i]}" || rc=1; done
for h in decode pcap tpacket_block; do
    printf '%-14s ' "$h"
    grep -E 'stat::number_of_executed_units|stat::peak_rss' "$WORK/$h.log" | tr '\n' ' '
    echo "corpus=$(ls "$WORK/corpus/$h" | wc -l) cov=$(grep -oE 'cov: [0-9]+' "$WORK/$h.log" | tail -1)"
done
ls "$WORK"/*-crash-* "$WORK"/*-leak-* "$WORK"/*-timeout-* 2>/dev/null && { echo "FINDINGS in $WORK"; rc=1; }
echo "work dir: $WORK"
exit $rc
