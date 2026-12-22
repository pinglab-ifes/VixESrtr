# ADR-0008: Steering labelled traffic into proof of transit tunnels

- Status: **accepted** (2026-12-21, final review in PR #55), with the maintainer's requirements below (section "Maintainer requirements").
- Implementation: phase 1 (reproduction) merged in #57; phase 2 (segment routing steering) merged in #58 (5ae3595d1c, 2026-12-22). LDP and BGP labelled forwarding are later phases, not started and not approved yet, tracked in #56. See "Plan, with gates".
- Date: 2026-12-21
- Issues: #51 (TC-HET, where the gap was found); #56 (destination-prefix protection at the egress, future ADR, not approved for implementation)
- Numbering: 0007 stays reserved for the remote egress confirmation, which stays pending.

## Context

A PoT tunnel is entered by IP routing. At the headend, a route sends a prefix into the tunnel. That is a static route into the tunnel interface, exported to a dataplane as `potroute4/6` (ADR-0006).

TC-HET (#51, `docs/research/pot/tc-het-proposal.md`) found that this route is not always consulted.

**Observed, in the first TC-HET version, on dataplane headends (pcap, dpdk, xsk, xdp):**
- **What reaches the headend:** the IGP of the tests (lsrp with `segrout`) gives every route a segment routing label. Traffic arrives at the headend already labelled with the node SID of the destination's router.
- **What the headend does:** the dataplane switches the label (`label4/6`: swap and forward). It never does the IP lookup that leads into the potroute.
- **Result:** the traffic crossed the PoT path as plain MPLS. The egress verified nothing and counted nothing, and its `enforce` policy did not apply, because the policy protects routeIDs of PolKA frames, not destinations. Only the hop-by-hop captures showed it.
- **Evidence kept:** the first TC-HET version is commit `ac157b6033`. The captures of that dry run were overwritten on the VM by the next run and are not kept. The figures are in `tc-het-proposal.md`. New evidence of the failure comes from the reproducer tests of phase 1 below, which run and are kept before any change.

**Not verified yet:**
- **Java headend:** the same behaviour on a Java headend. It is expected, because label switching does not consult the IP table, but it was not tested. Phase 1 tests it.
- **Other label sources:** LDP and BGP labelled routes.

This is a steering gap, not a weakness of the proof. Every packet that enters the tunnel is verified. The gap is about which packets enter it.

## Decision

### 1. The headend is an IP waypoint for protected destinations

**Trigger.** A headend H "has an applicable PoT policy" for prefix P in VRF V when:
- a route in V sends P into a PolKA tunnel with a `pot-profile`, and
- that route is the one installed for P.

This holds whichever dataplane forwards V: the Java dataplane, or an external one through `potroute`, or through a punt when the route is not offloaded.

**Steered labels.** For every such (P, V), the labels H owns whose forwarding equivalence class covers P are steered:
- the segment routing node SID of the router that owns P;
- the prefix SID of P, if one exists;
- an LDP or BGP per-prefix label for P (not in phase 2, see the scope below).

**Scope of phase 2 (maintainer decision, 2026-12-22): segment routing only.** Phase 2 steers the segment routing labels of the first two items, the global block labels of lsrp, isis, ospf, bgp and pvrp. LDP and BGP labelled forwarding are not steered by phase 2. Each gets its own later phase, with its own regression tests and pull request, tracked in #56. Until then, LDP and BGP labelled traffic to a protected prefix can still pass the headend without proof of transit (security model, bypass scenarios).

**What steering does.** A steered label terminates at H: pop it, then IP lookup in V. This is the existing `mylabel4/6 <label> <vrf>` action of the Common Message API, already sent today for labels local to a VRF.
- **Protected traffic:** a packet to P takes the potroute and enters the tunnel.
- **Other traffic:** a packet to another prefix of the same router follows its IGP route, which pushes the label again. It continues as MPLS with one extra lookup at H.

**Not steered.** Adjacency SIDs, labels whose class does not cover a protected prefix, and labels below the top of a stack (section 4).

**Where it is computed.** In the Java control plane, where the label table is built. The same entries then serve the Java dataplane and every external dataplane. There is no new Common Message API message and no dataplane code.

### 2. Default and scope

- **On by default** wherever an applicable PoT policy exists (section 1).
- **No global change:** without an applicable PoT policy the label table, the forwarding and the messages sent to the dataplanes are identical to today's. Legacy MPLS and segment routing behave as before for every label that does not cover a protected prefix.
- **Per-VRF opt-out:** a knob in the VRF, `polka pot label-steering disable` (the exact CLI shape follows ADR-0005).
- **Impact of the opt-out:**
  - Labelled traffic towards the VRF's protected prefixes is switched past the headend without proof of transit. The egress neither sees nor counts it, and `enforce` does not apply to it.
  - The PoT guarantees then cover only the traffic that the headend routes by IP.
  - `show polka pot install` lists the VRF with steering disabled and the prefixes this leaves exposed. The opt-out is for deployments that steer labelled traffic in some other way, and that accept this.

### 3. Visibility

`show polka pot install` gets a `steer` section. For each steered label it shows:
- the label, VRF and address family;
- the prefixes that caused the steering;
- the label's previous action;
- the per-dataplane installation state.

The section also lists the VRFs that opted out, with their exposed prefixes. CI and TC-HET check it with `pot-expect.py`.

### 4. Semantics to validate (requirement 4)

The record does not assume these. Phase 2 measures each one on Java and on every external dataplane:
- **Termination:** a steered label is popped exactly once.
- **Stacks:** with more labels below it, the packet is not IP-looked up; the next label is handled by the label table as today. This is a remaining bypass (security model), not something steering covers.
- **VRF:** the IP lookup is in the VRF of the protected route, and nowhere else.
- **IPv4 and IPv6:** separately (`mylabel4` and `mylabel6`; node SIDs per address family).
- **Node SID:** steered.
- **Adjacency SID:** not steered, and passes unchanged.
- **Penultimate hop popping, when H itself owns the SID:** recorded as found.

## Maintainer requirements (2026-12-21)

The maintainer approved this record in principle, subject to:

1. **Mechanism:** the headend steering of section 1, with its visibility in `show polka pot install` (section 3).
2. **Default and opt-out:**
   - Steering is on by default when applicable PoT policies are configured.
   - Legacy MPLS and segment routing forwarding are not modified globally.
   - There is an explicit per-VRF opt-out, whose impact on the PoT guarantees is documented (section 2).
3. **Regression first:** the regression test is implemented and validated before forwarding changes. The issue is reproduced in the Java reference dataplane and in the applicable external dataplanes.
4. **Semantics:** label termination, VRF selection and IP lookup are validated, including multiple-label stacks, IPv4, IPv6, node SIDs and adjacency SIDs (section 4).
5. **Backward compatibility:** legacy MPLS, segment routing, PolKA, mPolKA and non-protected traffic.
6. **Dynamics:** behaviour is validated during:
   - PoT profile installation and removal;
   - route changes;
   - topology reconvergence;
   - dataplane reconnection;
   - multiple VRFs.
7. **Egress protection:** destination-prefix protection at the egress gets a separate issue (#56) and a future ADR. It is not implemented without explicit approval.
8. **Security model:** the remaining bypass scenarios are documented in the security model. No claim of universal fail-closed enforcement, or of complete protection against deliberately constructed MPLS label stacks, is made.
9. **ADR-0007:** stays pending.
10. **Evidence:** all experimental evidence is preserved, including the original failing tests.

## Plan, with gates

Each phase is its own pull request to `integration/pot`, with tests, evidence and maintainer approval. `master` is not touched.

**Phase 0 (this record).**
- ADR-0008 revised.
- `security-model.md` gets the remaining bypass scenarios.
- Issue #56.
- No code.

**Phase 1: reproduce, no forwarding change.**
- **Java reference:** `mpls-polkapot11`. A Java headend receives traffic to a protected prefix labelled with the owner's node SID. Variants cover an IPv4 and an IPv6 prefix, a label stack, and an adjacency SID. The egress counts nothing, and a capture shows the traffic as MPLS past the headend.
- **External dataplanes:** TC-HET variants with the segment routing labels left in place (no plain static routes up to the headend), with pcap, dpdk, xsk and xdp each as headend. `pothop.py` reports the unprotected measured traffic.
- **The tests assert the bypass as it exists today.** They pass in CI and on the VM, and they document the failure. Their runs (captures, `pothop.txt`, counters) are kept in `docs/research/pot/evidence/` as the original failing evidence.

Phase 1 status: implemented in PR #57. CI and two VM passes with the real backends are green (16 of 16 each, 8 bypasses reproduced per pass); see the evidence in [docs/research/pot/evidence/adr-0008-phase1/](../research/pot/evidence/adr-0008-phase1/README.md). The Java headend reproduces the bypass for every variant (node SID IPv4 and IPv6, label stack, adjacency SID), so the expectation of the context section is now verified.

**Phase 2: implement and validate.**

Phase 2 status: merged in #58 (5ae3595d1c), segment routing only. Steering is computed in `ipFwdTab` per VRF, recomputed on route, label, profile and policy changes, and exported as `mylabel`. Every validation of the plan below has a test, listed with its results in [docs/research/pot/evidence/adr-0008-phase2/](../research/pot/evidence/adr-0008-phase2/README.md). CI and two VM passes with the real backends are green at 7fea6da6b2 (24 of 24 each, 0 unprotected frames apart from the 12 expected bypasses per pass). Phase 2 does not make every labelled packet fail closed: the bypasses that remain (a stack whose top label is not steered, a steered label with further labels below it, the adjacency SID itself, LDP and BGP labels, other labels, opted-out VRFs) are listed in the security model.

**Later phases: LDP, then BGP labelled unicast.** Not started. Each needs the maintainer's approval first, and then its own reproducer, regression tests, evidence and pull request, as phases 1 and 2. Tracked in #56.
- Implement sections 1 to 3.
- The phase 1 tests invert their assertions: the protected traffic is PoT on every hop, and the unprotected traffic of the same router stays MPLS and is delivered.
- The phase 1 evidence stays as it is.
- Validation:
  - **Semantics (section 4):** Java and every external dataplane.
  - **Compatibility, unchanged:**
    - the existing suites: `mpls-polka*`, `mpls-polkapot*`, `p4lang-rout18x` (PolKA and mPolKA), `p4lang-polkapot*`, `p4lang-polkahet*`, and the segment routing and MPLS self-tests;
    - plus a check that a topology without PoT exports byte-identical messages with the feature present.
  - **Dynamics, tests for:**
    - profile and tunnel route added and removed (the label goes from swap to waypoint and back);
    - the owner of a protected prefix changing;
    - a link failure with reconvergence;
    - a dataplane reconnection (the state resent, nothing stale);
    - two VRFs, one protected and one not, and one with the opt-out.
  - **Evidence:** CI, and two VM passes.

## Consequences

**What closes.** With the default, labelled traffic whose top label is the protected router's node SID (or the prefix's own label) enters PoT at the headend.

**What remains open.** Documented in the security model, and not covered by this record:
- adjacency SIDs;
- label stacks whose top label is not steered;
- labels for a router beyond the protected one;
- deployments with the opt-out;
- traffic that never reaches the headend.

Deliberately constructed label stacks can still avoid proof of transit. Issue #56 investigates egress protection for that.

**Cost.** One IP lookup at H for all traffic to routers that own protected prefixes, on every backend.

**Compatibility.** No change where no applicable PoT policy exists (section 2).

## Alternatives considered

- **A. Operational rule only:** place the PoT headend at the ingress of the labelled domain, or keep IP routing between them. This needs no code, but it breaks silently, as TC-HET showed. It is documented in the security model as a deployment rule whatever else is used.
- **B. Detection only:** visible but not fail-closed for the steered case. Kept as section 3, not as a replacement.
- **C. Steering at the headend:** this record.
- **D. Destination-prefix protection at the egress:** closes more of the crafted-stack cases, at the price of new per-packet state on the IP path of every dataplane. It is issue #56 and a future ADR, not approved for implementation.
- **E. Binding SID per PoT tunnel:** moves the decision to every ingress and needs SR policy machinery that PolKA tunnels do not have.
- **F. Inner lookup on label swap:** a new primitive on every backend, it costs eBPF verifier budget, and it does not generalise to stacks. Rejected.
