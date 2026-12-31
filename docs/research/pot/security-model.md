# PoT security model and limitations

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests.

Only the keyed PathSec profiles resist a deliberate on-path forger. CRC4EVER detects non-malicious deviation; Shamir detects deviation by nodes that lack shares but not reordering or replay. Results and papers from this platform must always name the profile.

### Assumptions

- Single administrative domain (as in all three papers). Control plane and router configuration are trusted. Secrets reach nodes through a secure out-of-band channel (operator or orchestrator over SSH/NETCONF).
- The p4lang channel between Java and its dataplane is trusted (local or management network).
- Adversary: can redirect traffic (skip, add, partial or complete detour, reorder hops), modify any header field, drop, inject and replay packets, and observe traffic. May compromise individual nodes and their secrets.

### Properties by profile

| Property | crc4ever (0x01/0x02) | shamir-m31 (0x10) | pathsec keyed (0x20/0x21/0x22) | pathsec-crc32-repro (0x2F) |
| --- | --- | --- | --- | --- |
| Path consistency (right node set) | yes, against non-malicious faults | yes | yes | non-malicious only |
| Order of traversal | yes (chain), non-malicious | **no** (paper) | yes | non-malicious only |
| Resists deliberate forgery | **no**: all inputs public | yes without shares; limited by 31-bit field | yes; bound by tag length (2⁻³² or 2⁻⁶⁴) and primitive | **no** |
| Packet payload integrity | no | no | no (header only, v1) | no |
| Replay protection | no | **no** (paper) | yes, with egress window where supported | no |
| Auditability | counters | counters | counters + export hook (blockchain later) | counters |

### Threats and controls

| Threat | Control |
| --- | --- |
| Header or routeID modification | egress checks routeID == profile’s authorized routeID (ROUTE\_MISMATCH); keyed profiles bind routeID through L₀ |
| Unauthorized path or routeID | no verifier profile → UNKNOWN\_PROFILE → drop in enforce |
| Missing metadata (PoT stripped, packet re-sent as plain 0x8842) | the egress marks the (VRF, routeID) of every active profile as protected; plain unicast PolKA ending there counts MISSING on every matching profile and is dropped if any of them is in enforce (ADR-0006 section 9); an egress dataplane without PoT cannot detect it (ADR-0006 open issue 1) |
| Downgrade to a weaker profile | profile is bound to one algorithm ID and epoch; a header with another algorithm for the same profile ID counts ALG\_MISMATCH and fails (golden vectors `*-alg-mismatch`) |
| Replay / pre-replay | keyed profiles: seq + epoch + window; other profiles: documented as unprotected |
| Offload bypass | capability-gated export; never export PoT tunnels as `polroute*`; test that removing a token stops tagging and drops in enforce |
| Legacy bypass | separate EtherType; legacy nodes drop or punt; tests send PoT packets to legacy configs |
| Punt flooding (unknown EtherType to CPU) | existing CoPP; documented as a DoS surface |
| Key compromise | per-node, per-epoch keys; rotation via epoch; a compromised node can forge its own hop and, with stolen keys, others’ (paper Sec. II-B) |
| Unauthorized configuration | out of scope (trusted control plane); secrets masked in show/log/debug, encrypted in config |
| Secrets in Git | test configs use clearly fake keys; no real experimental keys committed |
| Traffic never steered into the PoT tunnel (labelled traffic switched past the headend) | **partial**: ADR-0008 (accepted in principle, not implemented) steers the top label that covers a protected prefix; the remaining scenarios are below |

### Bypass scenarios: traffic that never enters proof of transit

**What PoT covers.** PoT proves the path of packets that travel in a PoT tunnel. It does not decide which packets enter the tunnel. A packet that never enters it is never verified, so no egress policy (`enforce` included) applies to it, and no counter records it.

**What TC-HET showed (#51).** Traffic labelled by segment routing was switched by dataplane headends past their potroute.

**What ADR-0008 does about it.** Phase 2, merged in #58, implements it for segment routing labels (the global block labels of lsrp, isis, ospf, bgp and pvrp). A label is steered only when it covers a protected prefix, and only where the label table looks at it: on top of the stack, or after the headend popped one of its own local labels above it.

The following scenarios remain open with ADR-0008 phase 2 merged. They are not detected, and nothing fails closed for them. Results and papers that use label steering must list them:

| Scenario | Why it bypasses | Status |
| --- | --- | --- |
| Steering opted out in a VRF | labelled traffic to its protected prefixes is switched as before | documented impact of the opt-out (ADR-0008 section 2); listed in `show polka pot install` |
| Adjacency SID at the headend | an adjacency SID names a link, not a prefix; it is not steered. Measured on a Java headend (`mpls-polkapot11`) and on the pcap, dpdk, xsk and xdp headends (`p4lang-polkahet12`–`15`): lsrp installs the headend's own adjacency SID as a local label, so it is popped and a steered node SID below it enters PoT | the adjacency SID itself: open; #56 |
| Label stack whose top label is not steered (e.g. the node SID of a transit router, then the protected router's node SID) | the label table forwards on the top label; the traffic crosses as MPLS. Measured on Java (`mpls-polkapot11`, stack [node SID r3, node SID r4]) and on the four dataplane headends (`p4lang-polkahet12`–`15`, stack [node SID of the next node, node SID of the far end]) | open; #56 |
| Steered label with further labels below it | after the pop the next label is handled by the label table, without IP lookup | open, not measured yet; #56 |
| LDP and BGP labelled unicast | phase 2 is restricted to segment routing (maintainer decision, ADR-0008); each gets its own later phase with its own reproducer and pull request | open; #56 |
| Other labels (RSVP-TE, static, pseudowires) | not steered | open; #56 |
| Traffic that does not reach the headend at all | another path to the destination that avoids H | out of scope of headend steering; #56 |
| A router without ADR-0008 phase 2 | every labelled packet to a protected prefix is switched past the headend (measured on Java and on every dataplane in phase 1) | fixed by phase 2 for segment routing labels |

**What steering does not do (measured in phase 2).**
- **No forwarding loop.** A steered label is popped once and looked up once. Traffic it carries that is not protected goes back on its IGP route, which pushes the label towards the next hop and never back to the headend. Each such echo crossed the next hop exactly once (`mpls-polkapot11`, `mpls-polkapot14`, the latter through an IGP reconvergence).
- **No traffic between VRFs.** A label is steered only into the VRF that owns it, and the IP lookup after the pop is in that VRF only. With the same prefix in two VRFs, protected in one and not in the other, neither VRF's traffic reached the other's tunnel (`mpls-polkapot15`).
- **No change without PoT.** A router without a PoT tunnel route steers nothing, and its controller sends its dataplane the same messages as before phase 2 (`docs/research/pot/evidence/adr-0008-phase2/`, compatibility check).

**Deployment rule, whatever else is used.** Place the PoT headend at the ingress of the labelled domain, or route by IP (no labels) between the ingress and the headend. Then the headend's IP lookup sees all the protected traffic. The TC-HET tests follow this rule (`misc/pot/genhet.py`).

**No universal guarantee.** No configuration of this platform guarantees that all traffic to a protected destination is proven, or fails closed. That holds especially against a node that constructs MPLS label stacks deliberately. The fail-closed rules below apply to PolKA and PoT packets: packets that are in a tunnel, or claim to be. Results and papers must state this scope.

### Fail-closed rules

These rules apply to PolKA and PoT packets. They say nothing about traffic that is never put into a PoT tunnel (see the bypass scenarios above).

1. Enforce + any non-PASS result → drop and count by reason.
2. Dataplane lacks the capability, or the profile is not installed (no `potstate ok`): the software path when the packet reaches the Java dataplane, which applies the same verification and policy; otherwise a drop route or a dropped packet, under any policy. The reason is counted and logged. Never plain forwarding (ADR-0006 section 4).
3. Unknown algorithm at transit → drop.
4. Malformed or truncated → drop before any further parsing.
5. Configuration that a backend cannot honour is rejected at commit with a reason; it is never silently degraded to monitor or off.
