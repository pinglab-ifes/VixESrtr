# TC-HET: heterogeneous end-to-end interoperability test

Status: **Implemented** and merged in `integration/pot` with PR #53 (b0e90beb11), tracked in #51. CI runs it with the real backends. The two VM passes are recorded in [evidence/tc-het/](evidence/tc-het/README.md). It needs no architectural change: it uses the tester, the dataplane profiles, the counters and the captures that already exist, plus test-only tooling.

The first version of this page was the proposal (PR #52). The sections below describe what was built and where it differs from the proposal.

## Goal

Every CRC4EVER backend was first validated alone: Java, p4udp, p4pcap, p4dpdk, p4xsk and p4xdp, each in a topology where it is the only dataplane. TC-HET checks that they interoperate on one path:
- a proof started by one implementation is updated by the others;
- it is verified by yet another;
- each hop's proof equals an independently computed reference, whatever the mix.

## Topology

One chain of six PolKA nodes, every one a different implementation (`misc/pot/genhet.py`):

```
r1 --- [r3] --- [r5] --- [r7] --- [r9] --- r10
java   pcap     dpdk     xsk      xdp      java
       (r2)     (r4)     (r6)     (r8)
```

- **Java ends:** `r1` and `r10` are Java routers.
- **Dataplanes:** `r3`, `r5`, `r7` and `r9` are dataplanes, each pinned to its backend with `addother ... feature <backend> polka` and controlled by the Java router below it.
- **Node ids:** a controller and its dataplane are one PolKA node. The ids are 1 to 6, from left to right.

## Test matrix

Roles: H headend, T transit, E egress. Every implementation takes every role at least once.

| Test | Headend | Transit | Egress |
| --- | --- | --- | --- |
| `p4lang-polkahet01` | Java r1 | pcap, dpdk, xsk, xdp | Java r10 |
| `p4lang-polkahet02` | pcap | dpdk, xsk | xdp |
| `p4lang-polkahet03` | xdp | xsk, dpdk | pcap |
| `p4lang-polkahet04` | dpdk | xsk, xdp | Java r10 |
| `p4lang-polkahet05` | xsk | dpdk, pcap | Java r1 |
| `p4lang-polkahet06` | Java r1 | pcap | dpdk |
| `p4lang-polkahet07` | Java r10 | xdp | xsk |

| Backend | Headend in | Transit in | Egress in |
| --- | --- | --- | --- |
| Java | 01, 06, 07 | — (Java transit is covered by `mpls-polkapot*`) | 01, 04, 05 |
| pcap | 02 | 01, 05, 06 | 03, 08 |
| dpdk | 04 | 01, 02, 03, 05 | 06, 09 |
| xsk | 05 | 01, 02, 03, 04 | 07, 10 |
| xdp | 03 | 01, 04, 07 | 02, 11 |

The positive tests carry IPv4 and IPv6 inside the tunnels, with pings of normal size and of 1468 bytes (the PoT limit on every backend, #34). The replies come back over plain PolKA tunnels on the same chain, so legacy PolKA is exercised in every test.

## Negative scenarios

`p4lang-polkahet08` to `11` put one dataplane at the egress each: pcap, dpdk, xsk, xdp. The egress protects two routes:
- **Route A, enforce:** from the Java end on the side with more transit nodes.
- **Route B, monitor:** from the other Java end.

| Scenario | How | Enforce (A) | Monitor (B) |
| --- | --- | --- | --- |
| Correct proof | tunnel with the right profile | delivered, pass | delivered, pass |
| Stripped PoT header | plain PolKA tunnel on the protected route | dropped, missing | delivered, missing |
| Path deviation (policy) | tunnel whose profile authorises another path | dropped, route-mismatch | delivered, route-mismatch |
| Genuine injected frame | `misc/pot/potref.py` frame | pass | pass |
| Corrupted proof | the same frame, one bit of the proof flipped | fail | fail |
| Bypass (path deviation with a valid routeID) | sent by the node before the egress without that node's processing, so the proof misses its hop | fail | fail (only where B has a transit node) |
| Stripped injected frame | the same frame as plain PolKA | missing | missing |

**Injected frames.** They are built by `potref.py` alone. The generator first checks each expected verdict with `potref.receive`. They go out once each, so the egress counts are exact: `fail` grows by exactly 2, or by 1 on a route without a transit node.

**How they are sent.** A frame injected next to a dataplane egress is sent by the controller of the node before it, out of that node's port (`packet inject sdnN`). That node does not process it. This is how the bypass is emulated.

## What each test establishes

The rows follow the maintainer's checklist for this validation.

1. **Every role on every backend:** the matrix above.
2. **The real topology:** the real backends in CI and on the VM. The all-pcap dry run (below) only checks the test logic.
3. **RouteID, proof and TTL at each hop:**
   - The dataplane ports are captured with `P4VETH_PCAP=<dir>` (`misc/pot/p4veth.sh`). That gives one tcpdump per port and direction: `<backend>-port<N>-tx.pcap` for what the dataplane sent, `-rx.pcap` for what it was given.
   - The Java ends are captured by the tester.
   - `misc/pot/pothop.py` prints a hop-by-hop table: RouteID, TTL, proof, expected proof, frames and captures.
4. **Reference proofs computed independently:**
   - `pothop.py` recomputes every RouteID, next hop (routeID mod P) and accumulated proof with `misc/pot/potref.py`, which shares no code with the Java or C implementations.
   - The proof must match on every hop.
   - The same packet, followed by its inner bytes, must lose exactly one TTL per hop.
5. **Negative scenarios:** the table above, enforce against monitor, on each dataplane egress.
6. **No unintended Java fallback:**
   - On counters: every controller's Java transit counters (`sdn1`, `sdn2`) stay at zero, and every message is acknowledged.
   - A dataplane egress's Java profiles stay at zero, and a dataplane headend has no route in the software fallback list (`!potroute4:...` in `pot-expect`).
   - On the wire, after the marker, no PolKA or PoT frame is punted to a controller. A controller sends PolKA or PoT frames out of its dataplane only when they are the injected ones (`pothop.py`, cpu port captures).
7. **The measured phase starts only once tunnels and profiles work:**
   - The measured destinations are loopbacks the IGP does not advertise. Before the tunnel works there is no path to them, so the warm-up pings can only succeed through PoT.
   - A snapshot is taken before the measured phase (`r2@pre` in the `.pot`). It must show every potroute and potprof installed and the egress profile already passing.
   - A marker frame (ethertype 0x88b6) from r1 and r10 dates the start of the measured phase in every capture. `pothop.py` requires every hop of every profile to be seen after it.
8. **Evidence kept:**
   - For every test, CI keeps the tester log, counters, captures of every port, `pothop.txt` and `hops.csv` (artifact `pot-heterogeneous-evidence`).
   - The VM pass script adds the environment and a SHA-256 manifest ([evidence/tc-het/](evidence/tc-het/README.md)).

## Findings made while building it

- **Segment routing bypasses a dataplane headend.**
  - **What happens:** the IGP in these tests (lsrp with `segrout`) labels the traffic. A dataplane headend that receives a labelled packet switches the label without the IP lookup that leads into its potroute, so the traffic crossed the PoT path as plain MPLS.
  - **How it showed:** the first version of polkahet02–07 passed on counters alone, because the warm-up traffic had used PoT. The captures showed that the measured traffic had not.
  - **What changed:** the tests now route the measured traffic with plain static routes up to the headend, and the replies up to the tail. `pothop.py` fails a test if measured traffic, labelled or not, crosses a protected region without PolKA.
  - **For the maintainers:** this concerns deployments as well. A PoT tunnel offloaded as a potroute protects IP traffic that the headend routes. It does not protect labelled traffic that the headend label-switches. This was observed on dataplane headends; a Java headend that receives labelled traffic was not tested. [ADR-0008](../../adr/0008-pot-labelled-traffic-steering.md) (accepted in principle) proposes steering at the headend. The remaining bypass scenarios are in [security-model.md](security-model.md). The captures of this first failing dry run were overwritten on the VM and are not kept; the failure will be reproduced and kept in ADR-0008 phase 1.
- **Dataplane counters are totals.**
  - **What happens:** a dataplane reports `potport_cnt` and `potprof_cnt` as totals since it started. `clear polka pot counters` clears the Java counters, not those.
  - **What changed:** the tests check the growth over the measured phase against the snapshot (`d:pass>0` in `pot-expect`), together with absolute zeros where a counter must never have moved.
  - **For the maintainers:** whether `clear` should reach the dataplanes would be a protocol change. It is left to the maintainers.

## How it runs

- **CI:** job `selftest-heterogeneous`. It builds every dataplane and checks that `cfg/p4lang-polkahet*.tst` are what `genhet.py` writes. It then runs each test with sudo in a network namespace, with all four dataplane profiles and with captures, and checks:
  - the tester result;
  - the counters (`pot-expect.py`);
  - that every test ran (a missing image would make one "not applicable");
  - every hop (`pothop.py`).
- **VM:** `sudo docs/research/pot/evidence/tc-het/pass.sh <n>`, twice. It runs the same steps and records the environment and checksums.
- **Dry run without root:** every dataplane is p4emu over libpcap, labelled with its backend's name for the captures (`p4veth.sh pcap:<label>`). This checks the tests and the tooling, not the backends.

## Open points for the maintainers

1. **CI:** whether `selftest-heterogeneous` becomes a required check on `integration/pot`.
2. **M3:** whether this TC-HET closes the M3 criterion, with M7 (Containerlab) reproducing it outside the tester later.
3. **Segment routing and potroute:** the finding above.
4. **Counter clearing:** whether `clear polka pot counters` should reach the dataplanes.
5. **Tofino and p4udp:** Tofino stays out until it has CRC4EVER (#17). p4udp could join as another node.
