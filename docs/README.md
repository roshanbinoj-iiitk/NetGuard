# NetGuard docs

## netguard-cli output format

One line per pcap record:

```
<ts> IPv4 TCP  <src>:<sport> -> <dst>:<dport> [<flags>] len=<wire> payload=<n>
<ts> IPv4 UDP  <src>:<sport> -> <dst>:<dport> len=<wire> payload=<n>
<ts> IPv4 ICMP <src> -> <dst> type=<t> code=<c> len=<wire>
<ts> IPv4 proto=<p> <src> -> <dst> len=<wire>          (IPv4, transport not parsed)
<ts> ETH ethertype=0x0806 len=<wire>                   (not IPv4: ARP, IPv6, VLAN...)
<ts> ... ERR=<reason> len=<wire>                        (malformed packet)
```

* `ts` - seconds.microseconds (or .nanoseconds for nanosecond pcaps), same as `tcpdump -tt`.
* `len` - frame length on the wire (pcap `orig_len`), same as tcpdump's `-e` "length".
* `payload` - TCP/UDP application bytes, same as tcpdump's per-protocol "length".
* `flags` - tcpdump letters: `F` FIN, `S` SYN, `R` RST, `P` PSH, `.` ACK, `U` URG,
  `E` ECE, `W` CWR; `none` if no flag is set.
* `frag=<bytes>` appears on non-first IPv4 fragments (no transport header to show).
* `ERR` reasons: `truncated-ethernet`, `truncated-vlan`, `truncated-ipv4`,
  `bad-ip-version`, `bad-ip-header-length`, `bad-ip-total-length`, `truncated-tcp`,
  `bad-tcp-header-length`, `truncated-udp`, `bad-udp-length`, `truncated-icmp`.

### Week 2 additions

Added only when they apply, so every week-1 line is unchanged:

| Token | Where | Meaning |
|---|---|---|
| `frag=<off>[+]` | before `len` | IPv4 fragment at byte offset `off`; `+` = more fragments follow. Not reassembled; non-first fragments show no ports/type. |
| `vlan=<id>[,<id>]` | suffix | 802.1Q / 802.1ad tags, outermost first (also tags the kernel stripped, live) |
| `ipopts=<n>` | suffix | IPv4 header carries `n` bytes of options |
| `ip-trunc` | suffix | datagram longer than what was captured (snaplen) |
| `ipcsum=` / `l4csum=` | suffix, `--verify-checksums` | `ok`, `bad`, `offload` (kernel: not computed yet), `partial` (fragment or not fully captured), `none` (UDP checksum 0) |

Checksums are off by default: captures taken on the sending host (or on veths)
hold *partial* TCP/UDP checksums because of checksum offload, so "bad" there is
expected. Live capture reads `TP_STATUS_CSUMNOTREADY` and reports `offload`.

## Verifying against tcpdump

```
scripts/compare_tcpdump.py --cli build/netguard-cli tests/data/*.pcap
sudo lab/live_check.sh build/netguard-cli      # live capture vs recording vs tcpdump
```
