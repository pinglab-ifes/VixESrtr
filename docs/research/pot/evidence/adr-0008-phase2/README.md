# ADR-0008 phase 2: segment routing labels steered into the PoT route

What and why: [ADR-0008](../../../../adr/0008-pot-labelled-traffic-steering.md). Phase 2 is restricted to segment routing (maintainer decision; LDP and BGP labelled forwarding are later phases, tracked in #56). The phase 1 evidence, the original failing tests, stays in [../adr-0008-phase1/](../adr-0008-phase1/README.md).

## What is validated, and where

| Requirement | Tests | Evidence |
| --- | --- | --- |
| Steering, its default and visibility | `mpls-polkapot11` (Java), `p4lang-polkahet12`–`15` (pcap, dpdk, xsk, xdp headends) | the `steer` rows of `show polka pot install`; PoT on every hop (`pothop.py`) |
| Per-VRF opt-out and its impact | `mpls-polkapot12` | nothing steered, the labelled traffic unverified, the exposed prefixes listed |
| Label termination, VRF, IPv4 and IPv6, node SIDs | `mpls-polkapot11`, `p4lang-polkahet12`–`15` | counters, captures |
| Label stacks and adjacency SIDs, Java and every external dataplane | `mpls-polkapot11`, `p4lang-polkahet12`–`15` | [node SID of a transit node, node SID of the owner] crosses as MPLS (a remaining bypass); [the headend's adjacency SID, node SID of the owner] is steered |
| PoT profile installation and removal, original label action restored | `mpls-polkapot13` (Java, `show mpls forwarding`), `p4lang-polkahet16`–`19` (every dataplane, after phase) | after the removal no steer row, the label back to its swap, the labelled traffic crosses as MPLS with its original label |
| Route changes, owner of the prefix changing | `mpls-polkapot13` | steered, swap, steered again; the owner's node SID follows the owner |
| Topology reconvergence | `mpls-polkapot14` | the label stays steered while its previous action follows the IGP |
| Dataplane reconnection | `p4lang-polkahet16`–`19` (`P4VETH_RESTART`) | one more negotiation; steering installed again (`p4:mylabel`); PoT on every hop after it |
| Multiple VRFs, no leak between them | `mpls-polkapot15` | each VRF's label steered into its own VRF; neither profile counts the other VRF's traffic |
| No forwarding loop | `mpls-polkapot11`, `mpls-polkapot14` | each unprotected echo crosses the next hop exactly once |
| Legacy messages unchanged without PoT | `compat.sh` | final label tables of seven p4lang tests without PoT identical to the base commit |
| Ordinary MPLS, segment routing, PolKA, mPolKA | `regress.sh`, CI (`mpls-polka*`, `p4lang-rout18x` and `p4lang-polkapot*` on every dataplane) | see below |

## Results

### Without root on the VM, at b3fb144cb8 (`unpriv.tar.xz`, text in `compat/` and `regress/`)

**Compatibility without PoT (`compat.sh 305a0245a4`).** Seven p4lang tests without PoT, one p4emu dataplane behind `misc/pot/p4rec.py`, three runs each: the base commit, the base again, and this tree.
- **Tests:** `p4lang-rout003` and `004` (MPLS with LDP), `131` and `132` (segment routing TE), `180` (PolKA), `182` and `184` (mPolKA).
- **Strict criterion, label table:** the final label table sent to the dataplane is identical, byte for byte, between the base and this tree in all seven, as between two runs of the base. Only the label value and the randomly allocated neighbour ids and outgoing labels are masked.
- **Whole stream:** it differs between two runs of the same base jar already. Random labels, neighbour ids and port MACs differ, and the number of `mod` messages depends on timing. `compare.txt` shows this for both pairs. No PoT message appears in any recording.

**Ordinary MPLS and segment routing (`regress.sh`, two tests in parallel).**

| Suite | Tests | Failed |
| --- | --- | --- |
| every `mpls-*` self-test (LDP, SR, TE, pseudowires, BIER, NSH, PolKA, PoT...) | 232 | 0 |
| `rout-lsrp*` with segment routing | 9 | 0 |
| `rout-isis*` with segment routing | 13 | 0 |
| `rout-ospf*` with segment routing | 7 | 0 |
| `rout-pvrp*` with segment routing | 6 | 0 |
| `rout-bgp*` with segment routing | 9 | 0 |

No test failed, so none was rerun with the base jar.

**Dry run of TC-HET** (every dataplane as p4emu over libpcap, `P4VETH_RESTART=3`).
- `p4lang-polkahet01`, `08` and `12` to `19`: 118, 161, 145, 127, 127, 145, 153, 135, 135 and 153 checks, 0 failed.
- `pothop.py`: 10 tests, ok.

**Java.** `mpls-polkapot11` to `15`: 62, 20, 150, 74 and 78 checks, 0 failed. `mplscheck.py` ok. The 150 of `mpls-polkapot13` include the owner change added after b3fb144cb8.

### CI

*Filled in with the final commit.*

### VM passes with the real backends

*Two passes pending: `docs/research/pot/evidence/tc-het/pass.sh`, every `p4lang-polkahet*` test with captures of every dataplane port, then `mpls-polkapot11` to `15`.*

## Found while validating

- **Steering and label changes.** `mpls-polkapot14` found that after an IGP reconvergence the IPv6 node SID could stay unsteered. Twelve labelled frames crossed as MPLS. The steering was recomputed only when a route of the VRF changed, and the route of the protected prefix, a static route into the tunnel, does not change when the IGP moves the label. Since 70867b7a29, a label change of a VRF with PoT routes recomputes its steering. The test passed in every later run.
- **Measured phase after a reconnection.** In the first dry run of `p4lang-polkahet17` (dpdk headend), the IPv6 replies crossed as plain IP. The legacy tunnel back was not up again yet after the dataplane restart. This is unrelated to steering, but the measured phase had started before both tunnel directions were confirmed. The tests now repeat the whole gate after the reconnection.
