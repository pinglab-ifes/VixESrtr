# ADR-0008 phase 1: labelled traffic past a PoT headend, reproduced

What and why: [ADR-0008](../../../../adr/0008-pot-labelled-traffic-steering.md). This phase changes no forwarding. Its tests assert the bypass as it exists today, and their runs are the original failing evidence the maintainer asked to preserve (requirement 10). In phase 2 the same tests invert.

## Tests

- **`mpls-polkapot11` (Java reference):**
  - **Topology:** r1 - r2 - r3 - r4, where r2 is a Java PoT headend with tun1 to r4 through r3. The segment routing labels are fixed: base 16000 for IPv4 and 17000 for IPv6, plus the node index. The r2-r3 link has adjacency SID index 7.
  - **Labelled traffic:** r2 routes 9.9.9.4 and 9999::4 into the tunnel, and the IGP advertises both. r1 reaches them labelled with r4's node SID.
  - **Injected stacks:** r1 injects two echoes with the stacks [16003, 16004] (node SIDs r3, r4) and [16007, 16004] (adjacency r2-r3, node SID r4).
  - **Control:** 8.8.8.4 is not advertised. r1 routes it by IP to r2, which routes it into the tunnel.
- **`p4lang-polkahet12`–`15` (external dataplanes):** the TC-HET chain with the headend on pcap, dpdk, xsk and xdp in turn.
  - **Labelled traffic:** besides its IP-routed destination, the headend routes lo1 of the far Java end into the PoT tunnel. That address is advertised with a segment routing label.
  - **What `pothop.py` asserts:** the IP-routed traffic is PoT on every hop, and the labelled traffic crosses the protected region as MPLS (expected bypass).

## First observations (VM, without root, before the passes below)

**Java reproducer (`mpls-polkapot11`).** The labelled pings were delivered (`tping 100`). r4 verified nothing, r3 counted no PoT transit, and the control passed in PoT. The captures (`mplscheck.py`) showed:

| Variant | On r2 > r3 | At r4 |
| --- | --- | --- |
| node SID IPv4 | label 16004 | delivered |
| node SID IPv6 | label 17004 | delivered |
| stack [16003, 16004] | sent unchanged | 16004 after r3 popped 16003, delivered and answered |
| adjacency [16007, 16004] | r2 popped 16007 and sent [16004] | delivered and answered |
| control 8.8.8.4 | 5 PoT frames (0x88B5) | verified |

The Java headend therefore behaves as the dataplanes do. The record had only expected this.

**`p4lang-polkahet12`–`15`, every dataplane as p4emu over libpcap.** The bypass was reproduced in both directions of the tests, for IPv4 and IPv6, on each headend. The IP-routed control was protected on every hop.

## Passes

| File | What |
| --- | --- |
| `run1.tar.xz`, `run2.tar.xz` | two VM passes with the real backends, complete, with `SHA256SUMS` (added after they run) |
| `run1/`, `run2/` | their text results: `env.txt`, `pot-expect.txt`, `pothop.txt`, `hops.csv`, `mplscheck.txt`, `SHA256SUMS` |

They are produced by `docs/research/pot/evidence/tc-het/pass.sh`. It runs every `p4lang-polkahet*` test with captures, then `mpls-polkapot11`, then `pot-expect.py`, `pothop.py` and `mplscheck.py`. On the VM, as root:

```
sudo env HET_OUT=/home/vixesrtr/pot-work/adr8 docs/research/pot/evidence/tc-het/pass.sh 1
```

CI runs the same tests: `selftest-heterogeneous` for polkahet12–15, and the Java PolKA job for `mpls-polkapot11` with `mplscheck.py`.

## Results

*Pending: CI and the two VM passes.*
