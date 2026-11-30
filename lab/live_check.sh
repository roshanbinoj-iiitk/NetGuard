#!/usr/bin/env bash
# Week-2 live-capture check, inside the lab (run as root after lab/setup.sh):
#
#   1. start `netguard-cli --interface veth-fc` in fw (the AF_PACKET path),
#   2. at the same time record the same interface to a pcap,
#   3. generate ping / HTTP / UDP / VLAN+options+fragments traffic,
#   4. require that the live output equals `netguard-cli --pcap` of the
#      recording line for line (same kernel timestamps on both sockets),
#   5. if tcpdump is installed, also diff the live output against tcpdump.
#
# Usage: sudo lab/live_check.sh [path/to/netguard-cli]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "live_check.sh: must run as root (try: sudo $0)" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLI="$(realpath "${1:-$HERE/../build/netguard-cli}")"
TCPDUMP="${TCPDUMP:-tcpdump}"
work="$(mktemp -d)"; chmod 755 "$work"

www="$(mktemp -d)"; echo "hello from server" > "$www/index.html"
ip netns exec server python3 -m http.server 80 --bind 10.10.2.2 --directory "$www" >/dev/null 2>&1 &
http_pid=$!
ip netns exec server python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.10.2.2", 9999))
while True:
    d, p = s.recvfrom(2048); s.sendto(d, p)
' &
udp_pid=$!
trap 'kill $http_pid $udp_pid 2>/dev/null || true; rm -rf "$www"' EXIT
for _ in $(seq 50); do ip netns exec client curl -s -o /dev/null http://10.10.2.2/ && break; sleep 0.1; done
sleep 0.5

# Only the traffic we generate below: no stray ARP in either recording.
filter="icmp or tcp port 80 or udp port 9999 or (vlan and ip)"
if command -v "$TCPDUMP" >/dev/null; then
    ip netns exec fw "$TCPDUMP" -i veth-fc -nn -U -Z root -w "$work/live.pcap" "$filter" 2>/dev/null &
else
    ip netns exec fw dumpcap -q -i veth-fc -F pcap -w "$work/live.pcap" -f "$filter" 2>/dev/null &
fi
rec=$!
ip netns exec fw "$CLI" --interface veth-fc > "$work/live_all.txt" 2> "$work/live.err" &
ng=$!
sleep 1

ip netns exec client ping -c 3 -i 0.2 10.10.2.2 >/dev/null
ip netns exec client curl -s -o /dev/null http://10.10.2.2/
ip netns exec client python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
for m in (b"one", b"two"): s.sendto(m, ("10.10.2.2", 9999)); s.recvfrom(100)
'
ip netns exec client ping -c 1 -R 10.10.100.1 >/dev/null
ip netns exec client ping -c 1 -s 3000 10.10.100.1 >/dev/null
sleep 1
kill -INT "$ng" "$rec"; wait "$ng" || true; wait "$rec" || true

cat "$work/live.err"
# netguard captured everything (it has no BPF filter yet); keep the same
# packets the recorder kept, i.e. drop ARP and anything else unrelated.
grep -v ' ETH ethertype=0x0806 ' "$work/live_all.txt" > "$work/live.txt" || true
# dumpcap records nanoseconds; live output (like tcpdump) prints microseconds.
"$CLI" --pcap "$work/live.pcap" | sed -E 's/^([0-9]+\.[0-9]{6})[0-9]{3} /\1 /' > "$work/file.txt"

echo "work dir: $work"
echo "live: $(wc -l < "$work/live.txt") packets, recording: $(wc -l < "$work/file.txt") packets"
# Every field must match exactly, except timestamps: a packet that crossed a
# netns boundary has its kernel timestamp scrubbed, so each capturing socket
# stamps it separately and the two may differ by a few microseconds.
python3 - "$work/file.txt" "$work/live.txt" <<'PY'
import sys
a, b = (open(p).read().splitlines() for p in sys.argv[1:3])
bad = 0 if len(a) == len(b) else print(f"FAIL packet counts differ: {len(a)} vs {len(b)}") or 1
worst = 0.0
for i, (x, y) in enumerate(zip(a, b), 1):
    (tx, rx), (ty, ry) = x.split(" ", 1), y.split(" ", 1)
    worst = max(worst, abs(float(tx) - float(ty)))
    if rx != ry or abs(float(tx) - float(ty)) > 100e-6:
        bad += 1
        print(f"FAIL packet {i}:\n  file: {x}\n  live: {y}")
if bad:
    sys.exit(1)
print(f"OK   live AF_PACKET output matches the recording: {len(a)} packets, all fields equal, "
      f"max timestamp skew {worst * 1e6:.0f} us")
PY
if command -v "$TCPDUMP" >/dev/null; then
    python3 "$HERE/../scripts/compare_tcpdump.py" --tcpdump "$TCPDUMP" \
        --netguard-output "$work/live.txt" --ts-tolerance 100e-6 "$work/live.pcap"
fi
echo "(files kept in $work)"
