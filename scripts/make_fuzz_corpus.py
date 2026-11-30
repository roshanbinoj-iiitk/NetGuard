#!/usr/bin/env python3
"""Regenerate fuzz/corpus/* seed inputs from tests/data/*.pcap."""
import glob
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def frames(path):
    data = open(path, "rb").read()
    big = data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
    fmt = ">IIII" if big else "<IIII"
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(fmt, data[off:off + 16])
        yield data[off + 16:off + 16 + incl]
        off += 16 + incl


def write(sub, name, blob):
    d = os.path.join(ROOT, "fuzz", "corpus", sub)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as fh:
        fh.write(blob)


for pcap in sorted(glob.glob(os.path.join(ROOT, "tests", "data", "*.pcap"))):
    base = os.path.basename(pcap)[:-5]
    write("pcap", base, open(pcap, "rb").read())
    seen = set()
    for i, f in enumerate(frames(pcap)):
        if f in seen:
            continue
        seen.add(f)
        write("decode", f"{base}_{i}", bytes([i & 0x0F]) + f)  # first byte = option knobs

# A TPACKET_V3 block holding two frames (layout from <linux/if_packet.h>).
frs = list(frames(os.path.join(ROOT, "tests", "data", "udp.pcap")))[:2]
block = bytearray(4096)
starts = [64, 320]
for k, (at, f) in enumerate(zip(starts, frs)):
    nxt = starts[1] - starts[0] if k == 0 else 0
    # next_offset sec nsec snaplen len status mac net
    struct.pack_into("<IIIIIIHH", block, at, nxt, 1, 0, len(f), len(f), 0, 80, 94)
    block[at + 80:at + 80 + len(f)] = f
struct.pack_into("<III", block, 0, 1, 0, 0)      # version, offset_to_priv
struct.pack_into("<III", block, 8, 1, 2, 64)     # block_status, num_pkts, offset_to_first_pkt
write("tpacket_block", "two_udp", bytes(block))
print("corpus written under fuzz/corpus/")
