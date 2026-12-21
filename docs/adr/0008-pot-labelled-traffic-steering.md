# ADR-0008: Steering labelled traffic into proof of transit tunnels

- Status: proposed (2026-12-21), for maintainer review. Nothing here is implemented.
- Date: 2026-12-21
- Issues: #51 (TC-HET, where the gap was found)
- Numbering: 0007 stays reserved for the pending remote egress confirmation.

## Context

A PoT tunnel is entered by IP routing. At the headend, a route sends a prefix into the tunnel. That is a static route into the tunnel interface, exported to a dataplane as `potroute4/6` (ADR-0006).

TC-HET (#51, `docs/research/pot/tc-het-proposal.md`) found that this route is not always consulted.

**Verified on the captures of the first TC-HET version (dataplane headends pcap, dpdk, xsk and xdp):**
- **What reaches the headend:** the IGP of the tests (lsrp with `segrout`) gives every route a segment routing label. Traffic arrives at the headend already labelled with the node SID of the destination's router.
- **What the headend does:** the dataplane switches the label (`label4/6` entry: swap and forward). It never does the IP lookup that leads into the potroute.
- **Result:**
  - The traffic crossed the PoT path as plain MPLS.
  - The egress verified nothing, so it counted nothing.
  - Its `enforce` policy did not apply, because the policy protects routeIDs of PolKA frames, not destinations.
  - Only the hop-by-hop captures showed it. The counters passed because other traffic had used the tunnel.

**Not verified:**
- **Java headend:** the same behaviour on a Java headend. It is expected, because label switching does not consult the IP table, but it was not tested.
- **Other label sources:** label distribution other than segment routing (LDP, BGP labels).

This is a steering gap, not a weakness of the proof. Every packet that enters the tunnel is verified. The gap is about which packets enter it.

**Why it matters:**
- **No fail-closed path:** a protected prefix can be reached without proof of transit, and nothing fails closed.
- **Deliberate bypass:** a node upstream of the headend can bypass the tunnel on purpose by sending labelled traffic.

## Decision (proposed)

### 1. Make the headend an IP waypoint for protected destinations

When a headend H has a PoT tunnel route for prefix P in VRF V, every incoming label at H whose forwarding equivalence class includes P terminates at H. "Terminates" means pop and IP lookup in V, the existing `mylabel4/6 <label> <vrf>` action.

In the segment routing case, that label is the node SID of the router that owns P. The IP lookup then decides each packet:
- **Protected packets:** a packet to P takes the potroute and enters the tunnel.
- **Unprotected packets:** a packet to another prefix of the same router follows its IGP route, which pushes the label again. It continues as MPLS with one extra lookup at H.

**Where it is computed:** in the Java control plane, where the label table is built. The same rule applies to the Java dataplane, which does the lookup itself, and to every exported dataplane, which receives `mylabel` instead of `label` for those labels.

**What does not change:**
- no new Common Message API message;
- no dataplane code: `mylabel4/6` exists in the shared engine and in p4xdp, and P4 targets already implement it for VPNs.

**When an entry changes back:** the rule is evaluated whenever a PoT tunnel route or the label table changes. When the tunnel route disappears, the label returns to swap.

### 2. Make the steering visible

`show polka pot install` lists every label turned into a waypoint: label, VRF, the prefixes that caused it, and the dataplane state. CI and TC-HET check this list.

### 3. Keep the decision explicit

Steering is on by default wherever a PoT tunnel route exists: fail-closed by default. A per-VRF knob turns it off, for a deployment that steers labelled traffic in some other way, for example a binding SID. The knob is something like `polka pot label-steering disable` in the VRF; the exact CLI shape follows ADR-0005.

## Consequences

- **Closed:** with the default on, labelled traffic towards a protected prefix enters PoT at the headend. That covers the segment routing node SID and an LDP per-prefix label alike.
- **Cost:** one IP lookup at H for all traffic to the routers that own protected prefixes, not only the protected traffic. This is a per-packet cost on the headend, on every backend.
- **Residual risk:**
  - **What is not covered:** a node that crafts a label stack on purpose can still steer traffic around H. Examples are a label that ends beyond H's protected router, or an adjacency SID.
  - **Why the headend cannot fix it:** H only sees labels that reach it.
  - **What would:** closing it in general needs the egress side (alternative D) or not trusting upstream labels at all.

  This record narrows the gap to deliberate label crafting. It does not close it.
- **Interactions to test:**
  - TI-LFA and ECMP (the label at H may be one of several paths);
  - penultimate hop popping when H itself owns the SID;
  - several headends for one router;
  - mPolKA (out of scope for PoT, ADR-0004, so not affected).
- **Tests:**
  1. a Java-only reproducer of the gap (`mpls-polkapot11`), first without the fix;
  2. TC-HET variants with the segment routing labels left in place (no plain static routes) for the Java headend and every dataplane headend. `pothop.py` must find no measured traffic crossing the region unprotected, and traffic to an unprotected prefix of the same router must stay MPLS beyond H and be delivered;
  3. the waypoint list in `show polka pot install`.

## Alternatives considered

- **A. Operational rule only:** place the PoT headend at the ingress of the labelled domain, or keep IP routing between the ingress and the headend. This needs no code, but it is easy to break silently. TC-HET broke it without noticing until the captures were checked. It should be documented whatever is decided.
- **B. Detection only:** warn when a protected prefix is reachable by a label switched at H, without changing forwarding. It is visible but not fail-closed. It is part of this proposal (section 2), not a replacement.
- **C. Steering at the headend:** this proposal.
- **D. Prefix protection at the egress:**
  - **How:** an egress profile also lists destination prefixes. A packet to those prefixes that leaves the egress without having arrived in a verified PoT frame is dropped (enforce) or counted (monitor).
  - **What it gives:** this closes the residual risk of C.
  - **What it costs:** it is a new profile attribute and new per-packet state on every dataplane (a check on the IP path, not only on the PoT path). It also assumes the egress is on every path to the prefix.
  - **Proposed as:** a later, separate record if the maintainers want it.
- **E. Binding SID:** give each PoT tunnel a label, and have the labelled-domain ingress push it. This is the segment routing way, but it moves the decision to every ingress and needs SR policy machinery that freeRtr's PolKA tunnels do not have.
- **F. Inner lookup on label swap:** the dataplane peeks at the IP header under the label when swapping. This is a new primitive on every backend, it costs eBPF verifier budget on p4xdp, and it does not generalise to label stacks. Rejected.

## Open questions for the maintainers

1. Accept C (with B), and D later if wanted?
2. Default on (fail-closed) with an opt-out per VRF, or off by default?
3. Should the Java reproducer (`mpls-polkapot11`) and the documented operational rule (A) land first, before any change to forwarding?
