#!/usr/bin/env python3
"""Check netguard-cli output against tcpdump, field by field.

For every packet it compares: timestamp, ethertype, VLAN IDs, frame length,
IP addresses, protocol, ports, TCP flags, TCP/UDP payload length and ICMP
type (for the common types tcpdump names).

    scripts/compare_tcpdump.py --cli build/netguard-cli tests/data/*.pcap
    scripts/compare_tcpdump.py --netguard-output live.txt --ts-tolerance 100e-6 live.pcap

tcpdump runs as `tcpdump -nn -tt -e -r FILE`: -nn = no name/port lookups,
-tt = epoch timestamps, -e = show the link layer (frame length, VLAN tags).
Exit status is 0 only if every field of every packet matches.
"""
import argparse
import os
import re
import subprocess
import sys

TCPDUMP_LINE = re.compile(
    r"^(?P<ts>\d+\.\d+) \S+ > \S+, ethertype \S+ \((?P<etype>0x[0-9a-f]{4})\), "
    r"length (?P<len>\d+): (?P<rest>.*)$")
VLAN_PREFIX = re.compile(
    r"^vlan (?P<id>\d+), p \d+, ethertype \S+ \((?P<etype>0x[0-9a-f]{4})\), (?P<rest>.*)$")
IP_PAIR = re.compile(
    r"^(?P<src>\d+\.\d+\.\d+\.\d+)(?:\.(?P<sport>\d+))? > "
    r"(?P<dst>\d+\.\d+\.\d+\.\d+)(?:\.(?P<dport>\d+))?: (?P<proto_text>.*)$")
ICMP_TYPES = {"echo request": 8, "echo reply": 0, "time exceeded": 11}
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}

NG_HEAD = re.compile(
    r"^(?P<ts>\d+\.\d+) (?:"
    r"ETH ethertype=(?P<etype>0x[0-9a-f]{4})"
    r"|IPv4 (?P<proto>\S+) (?P<src>[\d.]+)(?::(?P<sport>\d+))? -> (?P<dst>[\d.]+)(?::(?P<dport>\d+))?"
    r")?(?P<tail>.*)$")


def tcpdump_fields(line):
    m = TCPDUMP_LINE.match(line)
    if not m:
        return {"unparsed": line}
    f = {"ts": m["ts"], "etype": m["etype"], "len": m["len"]}
    rest, vlans = m["rest"], []
    while (v := VLAN_PREFIX.match(rest)):  # one per 802.1Q / 802.1ad tag
        vlans.append(v["id"])
        f["etype"], rest = v["etype"], v["rest"]
    if vlans:
        f["vlan"] = ",".join(vlans)
    if f["etype"] != "0x0800":
        return f
    ip = IP_PAIR.match(rest)
    if not ip:
        return f
    f.update(src=ip["src"], dst=ip["dst"])
    text = ip["proto_text"]
    if ip["sport"]:
        f.update(sport=ip["sport"], dport=ip["dport"])
    if text.startswith("Flags ["):
        f["proto"] = "TCP"
        f["flags"] = re.match(r"Flags \[([^\]]*)\]", text)[1]
        f["payload"] = re.search(r", length (\d+)", text)[1]
    elif text.startswith("UDP, length"):
        f["proto"] = "UDP"
        f["payload"] = re.search(r"length (\d+)", text)[1]
    elif text.startswith("ICMP "):
        f["proto"] = "ICMP"
        for name, num in ICMP_TYPES.items():
            if text.startswith("ICMP " + name):
                f["itype"] = str(num)
    elif (p := re.match(r"ip-proto-(\d+)", text)):  # non-first fragment
        num = int(p[1])
        f["proto"] = PROTO_NAMES.get(num, f"proto={num}")
    return f


def netguard_fields(line):
    m = NG_HEAD.match(line)
    if not m:
        return {"unparsed": line}
    f = {"ts": m["ts"], "etype": m["etype"] or "0x0800"}
    if m["proto"]:
        f.update(proto=m["proto"], src=m["src"], dst=m["dst"])
        if m["sport"]:
            f.update(sport=m["sport"], dport=m["dport"])
    for tok in m["tail"].split():
        if tok.startswith("[") and tok.endswith("]"):
            f["flags"] = tok[1:-1]
        elif "=" in tok:
            key, val = tok.split("=", 1)
            f[{"type": "itype"}.get(key, key)] = val
    return f


def is_nanosecond(path):
    with open(path, "rb") as fh:
        magic = fh.read(4)
    return magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")


def compare(path, ng_lines, tcpdump, ts_tolerance):
    cmd = [tcpdump, "-nn", "-tt", "-e", "-r", path]
    if is_nanosecond(path) and ts_tolerance == 0:
        cmd.insert(1, "--time-stamp-precision=nano")
    td = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()
    name = os.path.basename(path)
    if len(td) != len(ng_lines):
        print(f"FAIL {name}: tcpdump printed {len(td)} packets, netguard-cli {len(ng_lines)}")
        return False
    problems = 0
    for i, (t_line, n_line) in enumerate(zip(td, ng_lines), start=1):
        t, n = tcpdump_fields(t_line), netguard_fields(n_line)
        for key, want in t.items():
            got = n.get(key)
            same = got == want
            if key == "ts" and not same and got and ts_tolerance > 0:
                same = abs(float(got) - float(want)) <= ts_tolerance
            if not same:
                problems += 1
                print(f"FAIL {name} packet {i}: {key}: tcpdump={want!r} netguard={got!r}")
                print(f"      tcpdump:  {t_line}\n      netguard: {n_line}")
    if problems == 0:
        print(f"OK   {name}: {len(ng_lines)} packets, all fields match tcpdump")
    return problems == 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cli", default="build/netguard-cli")
    ap.add_argument("--tcpdump", default=os.environ.get("TCPDUMP", "tcpdump"))
    ap.add_argument("--netguard-output", help="compare these saved lines (e.g. from live "
                    "capture) instead of running --cli on the pcap")
    ap.add_argument("--ts-tolerance", type=float, default=0.0,
                    help="seconds two timestamps may differ (live vs. recording)")
    ap.add_argument("pcaps", nargs="+")
    args = ap.parse_args()
    if args.netguard_output and len(args.pcaps) != 1:
        ap.error("--netguard-output takes exactly one pcap")
    results = []
    for p in args.pcaps:
        if args.netguard_output:
            with open(args.netguard_output) as fh:
                ng = fh.read().splitlines()
        else:
            ng = subprocess.run([args.cli, "--pcap", p], capture_output=True, text=True,
                                check=True).stdout.splitlines()
        results.append(compare(p, ng, args.tcpdump, args.ts_tolerance))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
