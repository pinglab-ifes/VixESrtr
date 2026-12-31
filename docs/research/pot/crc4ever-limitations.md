# What CRC4EVER cannot detect reliably

Status: slice 4 of #12. Applies to `crc4ever-crc32c` (0x01) and `crc4ever-crc32c-rb` (0x02) as implemented in the Java reference dataplane (ADR-0003).

CRC4EVER is an integrity check against **non-malicious** deviation: misconfiguration, FIB corruption, a wrong IGP decision, a stale route, a node that forwards without updating. It is not an authenticator. Every input to the proof is public, and CRC-32C is affine over GF(2). Results produced with it must say so, and must never be described as resisting an attacker (see `security-model.md`).

This page lists what the profile does not detect, why, and the evidence in the self-tests.

## How a packet is judged

The egress accepts a packet only if all of these hold (`potVerify.verify`):

1. the profile ID names a configured profile that is not `off`;
2. the algorithm and epoch match the profile;
3. the profile path resolves to node indices;
4. the routeID equals the routeID computed from the profile path;
5. the proof equals the reference value computed from the profile path.

Checks 4 and 5 catch different faults. The routeID check catches a headend or a node that builds or rewrites the route: skipped, added and reordered nodes (`mpls-polkapot02`, `mpls-polkapot03`) and a modified routeID (`mpls-polkapot05`, frame f2). The proof check catches packets that follow a different path than their intact routeID describes: the detour in `mpls-polkapot04`, where r2 never sees the packet. Everything below gets past both checks.

## 1. Intentional forgery

**Not detected.** The proof is computed from public values only:

- node IDs are the PolKA polynomials, derived from `polka enable <id> 65536 10` by `ifcPolka.generatePolynomial`; every node in the domain knows them;
- next-node indices are the segment-routing indices the IGP advertises;
- the seed is 0 (0x01) or CRC-32C(profile ID || routeID) (0x02), both visible in the packet.

Anyone who knows the profile path can compute the expected proof offline. `potCrc4ever.reference` does exactly that, and so does any script. A forger can therefore:

- **inject** a packet that never visited the path and still verifies;
- **skip** nodes: a node forwards straight to the egress and writes the proof the skipped nodes would have produced;
- **replay** captured packets: there is no sequence number or freshness, and the epoch is a configuration value, not a per-packet counter.

Evidence: `mpls-polkapot05` frame f0 is built offline from the values the code computes for route r2 r3 r4 (routeID `000000000000000000004003fff0401c`, proof `9944875d`). r3 injects it straight onto the r3-r4 link. r2 never sees it and r3 never updates it, yet the r4 profile counts `pass=1`. The unit check `hop is affine over gf(2)` in `test pot crc4ever` shows why solving for a proof is trivial: hop(a) ^ hop(b) ^ hop(c) = hop(a ^ b ^ c) for any inputs.

Forgery needs a keyed profile: PathSec (0x20, 0x21, 0x22), M5.

## 2. CRC collisions

Two different hop sequences can give the same 32-bit proof. Two different cases:

- **Random corruption of the proof field.** A corrupted proof matches the expected value with probability about 2⁻³² per packet. On a link with frame check sequences this is not a practical concern. Frame f1 in `mpls-polkapot05` flips one bit and is caught (`fail=1`).
- **Path collisions are deterministic, not random.** With seed 0x01 the proof depends only on the path (node IDs and indices), not on the packet. If a deviating path happens to give the same proof as the expected path, every packet on it passes, permanently. With 0x02 the seed also depends on the routeID, which changes the values but not the structure. A collision also needs the routeID to match, so in practice it matters only for deviations that keep the routeID (detours and misforwarding), not for headend-built routes.

Evidence: the unit check `no proof collision among ... simple paths` in `test pot crc4ever` enumerates every simple path of 2 to 6 nodes towards each egress over node indices 1-9 with the polynomials of `polka enable <id> 65536 10` (79 200 paths), and finds no collision. That holds for this domain only. A larger domain, other polynomials, or paths with repeated nodes would have to be checked again; no general guarantee follows from it. A deliberate collision is trivial to construct (section 1).

## 3. Non-participating nodes

**Not detected.** CRC4EVER proves which PolKA nodes processed the packet. It does not prove which boxes, links or layers carried it. A device that forwards frames without being a PolKA node never updates the proof and is invisible:

- an Ethernet bridge or switch, a bump-in-the-wire middlebox, a tap that forwards;
- the underlay of a PolKA link (GRE, VLAN, MPLS LSP, a provider L2 service): everything between two PolKA nodes counts as one hop;
- a node that relays the frame unchanged between two participating nodes, including a malicious one that also copies it.

Evidence: `mpls-polkapot09` puts r5, a plain Ethernet bridge, between r2 and r3. Every packet crosses it and the r3 profile counts `pass>0, fail=0`.

## 4. Other cases that pass verification

- **Node impersonation.** A device configured with another node's PolKA ID computes the same polynomial and the same update. CRC4EVER binds the proof to an ID, not to a device; there is no per-node secret.
- **Payload changes.** The proof covers the path only, not the inner packet (property "packet payload integrity: no" in `security-model.md`).
- **A transit node that is skipped by a node which knows the topology.** Same as section 1: the skipping node writes the skipped hops' values.
- **Order of identical hops.** Not reachable in a PolKA domain: a routeID cannot make one node send the same packet to two different next nodes, so a path cannot visit a node twice.

## 5. Convergence: failures that are real but expected

PolKA picks each hop's outgoing link from the IGP. While the IGP converges, a node can reach its next PolKA node through another router. The packet then follows a path its routeID does not describe, and the egress counts `fail`. That is correct: the packet did not take the authorized path. But it happens without any fault or attack, and under `enforce` those packets are dropped.

Observed: in an early run of `mpls-polkapot01`, r1 sent 5 packets to r2 through r3 before its direct adjacency to r2 was in use. r4 counted `fail=5` and r3 counted 5 transit packets on the r1-r3 link. The self-tests now clear the counters after convergence. Operators should expect `fail` counts during convergence, link flaps and maintenance. `monitor` or a delayed switch to `enforce` avoids dropping traffic in those windows.

## 6. What the tests do show

| Scenario | Detected by | Self-test | Counter |
| --- | --- | --- | --- |
| skipped node, route built by the headend | routeID | mpls-polkapot02/03 tun2 | route-mismatch |
| added node | routeID | mpls-polkapot02/03 tun3 | route-mismatch |
| reordered nodes | routeID | mpls-polkapot02/03 tun4 | route-mismatch |
| detour with intact routeID | proof | mpls-polkapot04 tun1 | fail |
| corrupted proof | proof | mpls-polkapot05 f1 | fail |
| modified routeID | routeID | mpls-polkapot05 f2 | route-mismatch |
| wrong epoch | epoch | mpls-polkapot05 f3, mpls-polkapot06/07 tun3 | stale-epoch |
| unknown profile | profile lookup | mpls-polkapot05 f4, mpls-polkapot06/07 tun2 | unknown-profile |
| algorithm mismatch | algorithm | mpls-polkapot05 f5, mpls-polkapot06/07 tun5 | alg-mismatch |
| malformed header | parser | mpls-polkapot05 f8-f12 | malformed |
| PoT header removed | missing | mpls-polkapot06/07 tun1, mpls-polkapot08 tun4 | missing |
| offline forgery | **not detected** | mpls-polkapot05 f0 | pass |
| non-participating bridge | **not detected** | mpls-polkapot09 | pass |
