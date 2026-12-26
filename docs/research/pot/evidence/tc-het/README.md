# TC-HET evidence: Java, p4pcap, p4dpdk, p4xsk and p4xdp in one PolKA chain

What the tests are and why they are built this way: [../../tc-het-proposal.md](../../tc-het-proposal.md). Tracked in #51, implemented in PR #53.

BMv2 joined the chain later (#61, PR #64): tests `p4lang-polkahet20` to `25`. Their passes, which rerun tests 01 to 19 too, are in [../bmv2/README.md](../bmv2/README.md) (B4) and `../bmv2/b4/`. Tofino joined after that (#17): tests `p4lang-polkahet26` to `31`, Tofino 2 on `tofino-model` with BMv2 as its neighbour, in [../tofino/README.md](../tofino/README.md) and `../tofino/het/`. Since then `pass.sh` and CI give BMv2 Thrift port 9091, because `bf_switchd` binds 9090. ADR-0009 phase 4 (#67) added `p4lang-polkahet32` to `37`: a covering route by plain IP, with the headend at each dataplane (pcap, dpdk, xsk, xdp, BMv2, Tofino), its PoT tunnels taken down and up, and its dataplane restarted (polkahet37, the Tofino headend, moves the tester's scheduled router reload from 5 to 15 minutes: #83); `pothop.py` checks the after phase too (see ADR-0009, "Phase 4 implementation notes"). The files below are those of PR #53, kept as they were.

## Contents

| File | What |
| --- | --- |
| `pass.sh` | the VM pass: every `p4lang-polkahet*` test, one tester run each, with sudo, every dataplane port captured; then `pot-expect.py`, `pothop.py` and a SHA-256 manifest |
| `run1.tar.xz`, `run2.tar.xz` | the two VM passes, complete (every capture, log and counter file, `SHA256SUMS`); 14 MB each unpacked |
| `run1/`, `run2/` | the text results of each pass, readable without unpacking: `env.txt`, `pot-expect.txt`, `pothop.txt`, `hops.csv`, `SHA256SUMS` |

Each `run<n>/` holds:

- `env.txt`: commit, kernel, DPDK, libbpf, libxdp, tcpdump and Java versions, hugepages, BPF sysctl.
- Per test, in `p4lang-polkahetNN/`:
  - `tester.log` and `result.txt`;
  - `p4lang-polkahetNN.pot`: the counters, with the `@pre` snapshot;
  - the Java end captures `-r1-eth1.pcap` and `-r10-eth1.pcap`;
  - `<backend>-port<N>-tx.pcap` and `-rx.pcap` for every dataplane port. Port 0 is the cpu port, port 1 faces the node before, port 2 the next.
- `pot-expect.txt`: every counter check.
- `pothop.txt` and `hops.csv`: every hop of every planned path, with RouteID, TTL, proof, expected proof, frames and captures. Also the injected frames with the verdict expected at the egress, and the measured-phase checks (no plain IP or MPLS across a protected region, no punt, no software PoT).
- `SHA256SUMS`: every file above.

## Reproduce

On the testbed VM, with the tree built (`src/d.sh`, `cj.sh`, `cp.sh`; `misc/forward/c.sh`; `misc/iface/c.sh`), DPDK hugepages set and tcpdump installed:

```
sudo docs/research/pot/evidence/tc-het/pass.sh 1
sudo docs/research/pot/evidence/tc-het/pass.sh 2
```

The results land in `/home/vixesrtr/pot-work/het/run<n>`, or in `$HET_OUT/run<n>`. To check a pass again from its files alone:

```
tar xJf docs/research/pot/evidence/tc-het/run1.tar.xz
python3 .github/scripts/pot-expect.py --pot run1/*/*.pot
python3 misc/pot/pothop.py run1/p4lang-polkahet*
(cd run1 && sha256sum -c SHA256SUMS)
```

CI runs the same steps in job `selftest-heterogeneous`. It keeps the same files as the `pot-heterogeneous-evidence` artifact for 30 days.

## Results

Two passes on the testbed VM, 2026-12-21, commit `122c0217c7` with no local change:
- **Environment:** kernel 7.0.0-30, DPDK 25.11.3 with hugepages, libbpf 1.6.3, libxdp 1.6.2, tcpdump 4.99.6, OpenJDK 25.0.5.
- **Privileges:** `kernel.unprivileged_bpf_disabled=2`, so p4xsk and p4xdp ran as real root, in native XDP mode.
- **CI:** the same tests passed in job `selftest-heterogeneous` (PR #53, run 50852460534).

The two passes give the same figures:

| Test | Roles (H > T > E) | Tester | Counter checks | Hop records | Measured traffic unprotected | PolKA/PoT punted | Sent by a controller (all injected) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| polkahet01 | java > pcap dpdk xsk xdp > java | pass | 118, 0 failed | 15 | 0 | 0 | 0 |
| polkahet02 | pcap > dpdk xsk > xdp | pass | 124, 0 failed | 18 | 0 | 0 | 0 |
| polkahet03 | xdp > xsk dpdk > pcap | pass | 124, 0 failed | 18 | 0 | 0 | 0 |
| polkahet04 | dpdk > xsk xdp > java | pass | 106, 0 failed | 15 | 0 | 0 | 0 |
| polkahet05 | xsk > dpdk pcap > java | pass | 106, 0 failed | 15 | 0 | 0 | 0 |
| polkahet06 | java > pcap > dpdk | pass | 109, 0 failed | 8 | 0 | 0 | 0 |
| polkahet07 | java > xdp > xsk | pass | 109, 0 failed | 8 | 0 | 0 | 0 |
| polkahet08 | negatives, pcap egress | pass | 161, 0 failed | 22 | 0 | 0 | 4 |
| polkahet09 | negatives, dpdk egress | pass | 161, 0 failed | 23 | 0 | 0 | 8 |
| polkahet10 | negatives, xsk egress | pass | 161, 0 failed | 23 | 0 | 0 | 8 |
| polkahet11 | negatives, xdp egress | pass | 161, 0 failed | 22 | 0 | 0 | 4 |

What the figures establish:

- **Every hop matches the reference.**
  - `pothop.py` reports 0 problems in all 22 test runs.
  - Every PoT frame on every hop of every path carries the routeID and the accumulated CRC4EVER proof that `potref.py` computes.
  - Every PolKA frame (legacy return tunnels, stripped scenarios) carries the planned routeID, and the routeID decodes at each sender to the node it was sent to.
  - Each packet followed over several hops loses exactly one TTL per hop. There are 25 to 108 such packets per test.
  - Example, polkahet02, profile 201:

    | Hop | Proof |
    | --- | --- |
    | pcap > dpdk | `00000000` |
    | dpdk > xsk | `3a45718a` |
    | xsk > xdp | `27ee2a78` |

    These are the values of `potref.proof(1, 201, [3, 4, 5])` after each node.
- **The negatives behave as specified on each dataplane egress.**
  - Route A (enforce) drops the stripped and the deviated traffic; route B (monitor) delivers the same traffic and counts it.
  - The injected frames give exactly the verdicts `potref.receive` predicts: genuine pass, corrupted fail, bypass fail, stripped missing.
  - `fail` grows by exactly 2 where the route has a transit node and by 1 where it has none.
- **No Java fallback.**
  - The Java transit counters of every controller and the Java profiles of every dataplane egress stay at zero.
  - No dataplane headend has a route in the software list.
  - In the measured phase no PolKA or PoT frame reached a controller, and the only ones a controller sent were the injected frames.
- **Gate.** Every test's `@pre` snapshot shows every potroute and potprof installed and the egress profile already passing before the measured phase.
- **Single-hop routes.** The routeID of the one-hop tunnels of polkahet08 and 11 (route B, the Java end straight to the egress) is all zeros, since the only node is the egress. The pcap and xdp egresses handled it like any other.
- **The headend's TTL.** The PolKA TTL at the headend is copied from the inner packet. The tables therefore show two starting values (255 and 254), depending on where the inner packet came from.
- **Not measured here:** performance (M8), MTU behaviour above the PoT limit (#34), and Tofino (#17).
