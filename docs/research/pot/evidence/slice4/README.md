# Slice 4 evidence: CRC4EVER self-tests in the Java dataplane

Collected on the remote Linux test VM (Ubuntu, kernel 7.0, JDK 25) on 2026-12-20. Branch `feature/pot-selftests` on top of `integration/pot` 113f96a943. The tests and how to run them are described in `../../selftests.md`; the limitations are in `../../crc4ever-limitations.md`.

Files in this directory:

- `<test>.pot`: what the test captured with `show polka pot counters`, and the `pot-expect` lines it is checked against;
- `<test>-<router>-eth<n>.pcap`: PolKA and PoT frames captured on that interface during the measured phase, extracted with `misc/pot/potdump.py --write` (other traffic removed). Decode them with `python3 misc/pot/potdump.py <file>`.

Node indices and values used below: r1..r4 are PolKA nodes 1..4. Route r2 r3 r4 has routeID `...4003fff0401c` and CRC4EVER proof `9944875d` at the egress. Route r3 r4 has routeID `...fffb001c` and proof `3a45718a`. Counters and captures are from run 1.

## Results of two full runs

| Run | tester | counter checks |
| --- | --- | --- |
| 1 (ended 05:53) | 9 cases, 0 failed | 9 tests, 313 checks, 0 failed |
| 2 (ended 05:57) | 9 cases, 0 failed | 9 tests, 313 checks, 0 failed |

The unit suites on the same build: header 37, capability 19, crc4ever 17, profile 20 checks, 0 failed.

## Negative tests

Each row lists the frames the egress received (from the capture), what the design says must happen, what happened, and the counters.

### mpls-polkapot02: skip, add, reorder (enforce)

| Scenario | Frames at r4 (capture) | Expected | Actual | Counters at r4 |
| --- | --- | --- | --- | --- |
| skip r3 (tun2) | `r4-eth2`: 5 x profile 102, route `5557fffd` (r2 r4), proof `4fa3edcb` | route-mismatch, drop | ping 0%; dropped | skip: pass 0, route-mismatch 5 |
| add r3 (tun3) | `r4-eth1`: 5 x profile 103, route `4003fff0401c` (r2 r3 r4), proof `9944875d`; profile expects r2 r4 | route-mismatch, drop | ping 0%; dropped | add: pass 0, route-mismatch 5 |
| reorder (tun4) | `r4-eth2`: 5 x profile 104, route `8ccb2ab6c03f` (r3 r2 r4), proof `9216cb15` | route-mismatch, drop | ping 0%; dropped | reorder: pass 0, route-mismatch 5 |
| control (tun1) | `r4-eth1`: 10 x profile 101, route `4003fff0401c`, proof `9944875d` | pass, deliver | ping 100% | corr: pass 10 |

All other counters on r2, r3 and r4 are 0, apart from transit: r2 ethernet1 20, ethernet2 5; r3 ethernet1 15, ethernet3 5 (the reordered tunnel enters at r3).

### mpls-polkapot03: the same, monitor

Same frames and counters as 02 (skip, add, reorder: route-mismatch 5 each; corr: pass 10). Expected and actual: the failing packets are counted **and delivered**; every ping is 100%. `r4-eth2` also holds the 25 legacy replies r4 sent back, against 10 in 02, because the failing tunnels now get answers.

### mpls-polkapot04: detour with an intact routeID

| Frames | Expected | Actual | Counters |
| --- | --- | --- | --- |
| `r3-eth3` (link from r1): 5 x profile 101, route `4003fff0401c` (r2 r3 r4), proof `00000000`. r1 reaches its first hop r2 through r3, so r2 never sees them | proof failure, drop; no route-mismatch | ping 0%; dropped | r4 corr: pass 0, fail 5, route-mismatch 0 |
| `r4-eth1`: the same 5 frames arrive with proof `3a45718a` (r3's update only), not `9944875d` | | | r2 transit 0 on every interface |
| control tun2, route r3 r4: 10 x profile 102, proof `3a45718a` | pass | ping 100% | r4 ctl: pass 10 |

The detoured packets carry exactly the proof of route r3 r4, which is what CRC4EVER is meant to expose.

### mpls-polkapot05: corrupted metadata and modified routeID

r3 injects one crafted frame per row towards r4 (`r4-eth1.pcap` holds all 13, in order).

| Frame | Change | Expected | Actual |
| --- | --- | --- | --- |
| f0 | none (built offline) | pass, delivered | pass 1 (**forgery not detected**, see limitations) |
| f1 | proof `9944875c` (one bit) | fail, drop | fail 1 |
| f2 | route `...4003fff14015` (xor r4 polynomial) | route-mismatch, drop | route-mismatch 1 |
| f3 | epoch 1 | stale-epoch, drop | stale-epoch 1 |
| f4 | profile 999 | unknown-profile, drop | unknown-profile 1 |
| f5 | algorithm 0x02 | alg-mismatch, drop | alg-mismatch 1 |
| f6 | algorithm 0x7f | unsupported, drop | unsupported (2 with f7) |
| f7 | algorithm 0x10, not enabled on r4 | unsupported, drop | |
| f8 | body length 8 for 0x01 | malformed, drop | malformed (5 with f9-f12) |
| f9 | PoT version 2 | malformed, drop | |
| f10 | flags 1 | malformed, drop | |
| f11 | profile 0 | malformed, drop | |
| f12 | PolKA version 1 | malformed, drop | |

Counters at r4: corr pass 1, fail 1, route-mismatch 1, stale-epoch 1, alg-mismatch 1; ethernet1 malformed 5, unsupported 2, unknown-profile 1. Exact, as every frame is sent once.

### mpls-polkapot06 (enforce) and mpls-polkapot07 (monitor): header removed, profile and configuration errors

| Scenario | Frames at r4 | Expected enforce / monitor | Actual enforce / monitor | Counters at r4 (both runs) |
| --- | --- | --- | --- | --- |
| PoT header removed (tun1) | `r4-eth1`: 5 x plain PolKA 0x8842, route `4003fff0401c`, the route profile corr protects | missing, drop / missing, deliver | 0% / 100% | corr: missing 5 |
| unknown profile (tun2) | `r4-eth1`: 5 x profile 300, route `fffb001c` | drop / drop | 0% / 0% | ethernet1: unknown-profile 5 |
| epoch (tun3) | `r4-eth2`: 5 x profile 105, epoch 2, route `5557fffd` | stale-epoch, drop / deliver | 0% / 100% | epoch: stale-epoch 5 |
| unresolved path (tun4) | `r4-eth2`: 5 x profile 106; profile path names 2.2.2.9 | unresolved, drop / deliver | 0% / 100% | unres: unresolved 5 |
| algorithm (tun5) | `r4-eth1`: 5 x profile 107, algorithm 0x02, proof `cbd92ecd` | alg-mismatch, drop / deliver | 0% / 100% | alg: alg-mismatch 5 |
| profile off (tun6) | `r4-eth1`: 5 x profile 108 | disabled, drop / drop | 0% / 0% | off: disabled 5 |
| control (tun7) | `r4-eth1`: 10 x profile 101, proof `9944875d` | pass | 100% / 100% | corr: pass 10 |

### mpls-polkapot08: legacy PolKA and a node without `polka pot`

| Scenario | Frames | Expected | Actual | Counters |
| --- | --- | --- | --- | --- |
| PoT through r3 without `polka pot` (tun1) | `r3-eth1`: profile 101 frames arrive at r3; `r4-eth1` and `r4-eth2` show no frame with route `4003fff0401c`, neither 0x88B5 nor 0x8842 | dropped at r3, never forwarded as plain PolKA | ping 0%; nothing reaches r4 | r4 corr: all 0, missing 0 |
| PoT to r3 as egress (tun6) | `r3-eth1`: 5 x profile 109 | dropped at r3 | ping 0% | none at r3 (no handler) |
| legacy through r3 (tun2) | `r4-eth1`: 5 x plain, route `fffb001c` | delivered | 100% | none |
| legacy through PoT-enabled r2 (tun3) | `r3-eth1` and `r4-eth2`: plain, route `8ccb2ab6c03f` | delivered | 100% | none |
| legacy on a protected route (tun4) | `r4-eth2`: 5 x plain, route `5557fffd` (profile prot) | missing, drop (downgrade protection) | 0% | r4 prot: missing 5 |
| legacy to r3 as egress (tun5) | replies `r3-eth1`: plain, route `80018001` | delivered | 100% | none |

In run 1, r2 counted one transit packet for tun1 against five for tun6, and `r3-eth1` holds one frame for profile 101. A rerun with extra captures (`mpls-polkapot08-rerun-*.pcap`) shows the full path: r1 sends 5 frames with proof `00000000`, r2 forwards 5 with proof `e7d5e38f` (its own update), r3 receives 5 and drops them. The single frame of run 1 did not reproduce. It does not change the result: in both runs no frame of that tunnel reached r4 in either form.

## Detection limits (positive results that are not proofs of security)

- mpls-polkapot05 f0: a frame built offline and injected at r3 passes at r4 (pass 1). CRC4EVER does not resist forgery.
- mpls-polkapot09: 10 x profile 101 cross the Ethernet bridge r5 (`r3-eth1.pcap`), r3 counts pass 10 and fail 0. A non-participating node is invisible.

## Offload prevention: p4lang-polkapot01 over p4emu

p4lang-rout180 with PoT on the tunnels from the controlled router r1 to r3, run against the p4emu dataplane (`p4lang5.ini`), which has no PoT support. Counters for this run are in `p4lang-polkapot01.pot`.

| Build | Result |
| --- | --- |
| as committed | tester success; r3 p4 pass 19, p6 pass 15, missing 0, fail 0; the legacy tunnels to r5/r6 pass `dping` (offloaded) |
| p4lang-rout180 on the same build (control) | tester success |
| mutation: offload guard in `servP4lang` disabled (`if (false && ...potActive())`), Java and p4emu rebuilt | tester fails, twice, at `r3 tping 100 10 2.2.2.204`: traffic routed through r1 into the PoT tunnel no longer arrives |
| guard restored, rebuilt | tester success |

To see why the mutant fails, a probe (VM only) ran the same test with its assertions kept up to the first ping that crosses the PoT tunnel at the dataplane and dropped after it, so r3's counters are always captured:

| Build | r3 counters after the remaining pings | Pings through the tunnel |
| --- | --- | --- |
| guard present (`offload-mutation-control.pot`) | p4: pass 14, missing 0; p6: pass 13, missing 0 | 100% (one 80%) |
| guard disabled (`offload-mutation-mutant.pot`) | p4: pass 0, **missing 30**; p6: pass 0, missing 0 | 0% |

With the guard disabled, the dataplane encapsulated the IPv4 tunnel as plain PolKA. r3 received it on the route its profile protects and dropped it as missing, which is the fail-closed outcome the design requires. IPv6 traffic for p6 did not reach r3 in any form in the mutant; that was not investigated further. The self-test therefore detects an unverified offload, and the guard is what keeps the tunnel in software.
