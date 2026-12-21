# Evidence: CRC4EVER in the p4xdp eBPF dataplane (#14, #34)

Collected on the remote Linux test VM on 2026-12-21:
- Ubuntu 26.04.1, kernel 7.0, JDK 25.
- libbpf 1.6.3 and libxdp 1.6.2.
- Commit `7a174bd2fc` of `feature/pot-xdp-crc4ever`, on top of `integration/pot` `06d89a16f8`.

The dataplane is `binTmp/p4xdp_kern.bin`, the native eBPF program in the kernel's XDP hook, loaded and controlled by `binTmp/p4xdp_user.bin`. It has its own maps and its own message handler (`p4xdp_msg.h`), so the C engine's validation does not carry over to it. CRC4EVER was ported to it, and it is checked here on its own.

How it runs:
- `cfg/p4lang-xdp.ini` starts `misc/pot/p4veth.sh xdp`. Each dataplane port is a veth pair, with the program attached in native (driver) XDP mode.
- A frame redirected into a veth in native mode is only received if the peer has an XDP program, so the tester side gets `p4xdp_pass.bin`.
- Loading eBPF needs `CAP_BPF` in the host's user namespace, so each pass was run by the maintainer with `sudo`. `misc/pot/netns-tester.sh` made a network namespace for every step that creates interfaces; no host interface is touched. All results are owned by the user, and no root-owned files were left.
- The profile uses p4xdp's own feature list, from upstream `p4lang4.ini`. So rout180 and rout181 run, and rout182 to 185 (mPolKA, which p4xdp does not have) are reported "not applicable" by the tester.

Files:
- `run1.txt`, `run2.txt`: one complete pass each. They list the environment, the verifier statistics, the eBPF conformance summary, the C engine's conformance summary, the tester results, the counter checks and the MTU probe.
- `p4xdpvec.txt`: run 1 of the eBPF conformance runner, every vector with its verdict.
- `<test>.pot`: counters and expectations from run 1.
- `p4lang-polkapot02-r3-eth1.pcap`, `p4lang-polkapot02-r4-eth1.pcap`: the PolKA and PoT frames of run 1, reduced with `misc/pot/potdump.py --write`. `potdump.txt` decodes them.
- `startup.txt`: from run 2, a separate start of `p4xdp_user.bin` on two veths with a dummy controller. It records what the dataplane announces and how its program is attached.

## Results

| Suite | Run 1 | Run 2 |
| --- | --- | --- |
| verifier, instructions processed (limit 1000000) | upstream 459114, with PoT 630203 | the same |
| `p4xdpvec`: golden vectors through the eBPF program | 62 vectors, 0 failed, 2 skipped; fallback ok; gating ok | the same |
| `p4lang-rout180`, `181` (legacy PolKA, with and without VLAN) | 2 passed, 182 to 185 not applicable, 0 retries | the same |
| `p4lang-polkapot01`..`03` | 3 cases, 0 failed, 0 retries | 3 cases, 0 failed, 0 retries |
| counter checks (`pot-expect.py`) | 29, 64, 34, 0 failed | 29, 64, 34, 0 failed |
| MTU probe (`misc/pot/mtu/run.sh p4lang-xdp`) | see below | identical |

CI (job `PolKA dataplane self-tests (p4xdp)` on PR #50, kernel 7.0) gave the same results. Its verifier count, 629496 + 707, is the same total split between the router and the receive function.

### Conformance of the eBPF program (`p4xdpvec`)

`p4xdpvec` loads the real `p4xdp_kern.bin` and configures it through `p4xdp_msg.h`, with the same text messages the controller sends. It then runs each golden vector through the verified program with `BPF_PROG_TEST_RUN`:
- **Verdict:** from the program's return value (drop or redirect), the transmit counter of the output port, and the CPU port prefix.
- **Reason:** from the PoT maps.
- **Bytes:** a forwarded frame must match the vector byte for byte. For the headend, the same fields as `p4potvec`: the inner TTL and checksum differ, because the dataplane routes the packet.

Every role is covered: headend, transit, and egress in enforce and in monitor. So is every reason: pass, fail, route mismatch, stale epoch, algorithm mismatch, unknown profile, malformed, unsupported, TTL expired, and missing (plain PolKA on a protected routeID).

The 2 skipped vectors are the two MPLS-inner headends, which the runner does not route; `p4potvec` skips the same two.

It also checks:
- **Fail closed:** a covering route forwards; a rejected `potroute4` punts its prefix instead; a rejected deletion removes the punt.
- **Gating:** `p4xdp_krno.bin`, the program for kernels before 6.5, has no PoT maps. It answers `potport` and `potroute4` with `fail no-pot` and punts the refused prefix.

### The dataplane does the work, not a software fallback

- **`startup.txt`:** the controller received `platform p4xdp` and the tokens `pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb`. The loader printed `proof of transit enabled`, and both veths show `xdp_router` attached in native mode (`xdp`).
- **polkapot02:** r1's Java PoT counters stay at zero over the measured phase (egress profiles `e1` and `e9`, transit on `sdn1`). Over the same phase, the eBPF program counted:
  - transit 15 on port 1;
  - profile 111: pass 2581 and missing 10;
  - profile 113: route-mismatch 10.
- **polkapot03:** the PoT prefixes that are not offloaded are punted (`fallback` `not-offloaded`), not forwarded by the covering route.
- **Captures:** r4 receives profile 201 with proof `9fa5b45b`, its expected value for path (r1, r4), after the eBPF transit. This is the same value as over p4pcap, p4dpdk and p4xsk.

### What the verifier required

p4xdp handles one frame in up to six passes of its loop. The verifier walks every path of each pass, and the upstream program already uses 459114 of its 1000000 instructions. Three changes were needed, each measured in CI on kernel 7.0:

1. **Inline receive path:** with the 0x88B5 receive path inline, the program went over the limit. It is now `potReceive()`, a global function, which the verifier checks once on its own. It returns the verdict and, for transit, the neighbor id (below 2^30, the `neirange` p4xdp announces).
2. **Packet bounds:** the verifier refused a read at a pointer recomputed with another variable offset. Every access to the PoT header now goes through one checked pointer.
3. **CRC-32C:** computed bit by bit, it cost the verifier about 370000 instructions by itself. Each unrolled step branches, and the two sides keep different known bits, so the paths are never merged. With the constant table of the C engine (a read-only map, one bounded load per byte), the receive function verifies in 707.

With proof of transit the program uses 63% of the verifier's budget. Anything added to p4xdp later should be measured the same way. The CI job records the statistics in `verifier.txt` for every change, and warns when the count passes 850000 (85% of the limit).

#### Verifier complexity is not packet-processing cost

The verifier's count is a load-time cost. It is the number of instructions the kernel's static analysis walks to prove the program safe, summed over every path and every round of the loop, and it is paid once when the program is loaded. It says nothing about how long a packet takes: a packet runs one path, once.

The static sizes give a better idea of the per-packet code:
- `potReceive` is 517 eBPF instructions in total;
- `xdp_router` grew from 5139 to 5399 instructions (+260) for the headend, the missing check and the call;
- a CRC4EVER hop is 10 table loads.

None of this is a performance measurement. Packet rate, latency and CPU cost of proof of transit on p4xdp (and on the other backends) are not measured yet; they belong to the benchmark plan (`../../benchmark-plan.md`, M8), on real NICs and not on veths. Conversely, a lower verifier count must not be read as a faster dataplane: the bitwise CRC that cost 370000 verifier instructions would have cost about 400 instructions per packet, against the 10 loads of the table.

### Legacy PolKA

Plain PolKA (0x8842) keeps its code path in p4xdp: route command 6 and the plain transit and egress are unchanged. The only addition is a lookup when a plain PolKA packet ends at this node on a routeID that a PoT profile protects (the missing check). With no PoT profile installed, that lookup finds nothing and the packet goes on as before. `p4lang-rout180` and `181` pass over p4xdp. All of `p4lang-rout180`..`185` pass over p4emu, p4pcap, p4dpdk and p4xsk, and the Java `mpls-polka*` suite passes too, in the CI of this PR.

## Reproduce

CI, job `PolKA dataplane self-tests (p4xdp)` of `.github/workflows/vixesrtr-ci.yml`: runs 50794805704 (code at `7a174bd2fc`) and the final run of PR #50.

On a Linux host with clang, libbpf and libxdp (here Ubuntu 26.04, kernel 7.0), from the repository root:

```
(cd src && ./d.sh && ./cj.sh && ./cp.sh) && (cd misc/forward && ./c.sh) && (cd misc/iface && ./c.sh)
sudo binTmp/p4xdpvec.bin misc/forward/pot_vectors_crc4ever.txt binTmp/p4xdp_kern.bin binTmp/p4xdp_krno.bin
cd src
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-rout18 other p4lang-xdp.ini discard 'p4lang-rout18[6-9]\.tst' retry 3 < <(sleep 86400)
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xdp.ini retry 3 < <(sleep 86400)
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst
cd .. && sudo env "PATH=$PATH" misc/pot/mtu/run.sh p4lang-xdp
```

The VM passes used the scripts kept here: `pass.sh` (the steps above, writing `run<n>/`), `startup-check.sh` (the start check) and `verifier-stats.c` (the statistics, also in the CI job). They have the VM's paths (`/home/vixesrtr`); change them for another host. On the VM they were `~/pot-work/xdp/run.sh`, `smoke.sh` and `ld` (built from `verifier-stats.c` with `clang -O2 -o ld verifier-stats.c -lbpf`), and each pass was started with `sudo ~/pot-work/xdp/run.sh <n>`.

The headend needs no headroom check like the DPDK one (#47): `bpf_xdp_adjust_head` itself refuses to grow a frame beyond the headroom the kernel gives the program.

### MTU (#34)

Sizes are those of the inner IP packet (the `size` of the ping). Each size was sent 5 times.

| Path | Size | Result |
| --- | --- | --- |
| PoT headend r4 → 2.2.2.203 and 4321::203 | 1468, 1469, 1472 | 100% |
| | 1473 | 0% |
| legacy PolKA r5 → 2.2.2.206 and 4321::206 | 1480 | 100% |
| | 1481, 1484, 1485 | 0% |

This is the same as p4xsk:
- an XDP redirect does not check the MTU either, so the headend sends frames up to 4 bytes over the 1500-byte link;
- the veth accepts a VLAN tag's worth more than its MTU;
- the legacy probe's reply comes back through a Java router, which caps that row.

See `../p4xsk/` and #34.
