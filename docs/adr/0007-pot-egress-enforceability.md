# ADR-0007: How a headend learns that a remote egress enforces a PoT profile

- Status: proposed (2026-12-20). Nothing in this record is implemented before the maintainer approves it, except the egress-local state of section 4, which every alternative needs and which introduces no protocol.
- Answers: ADR-0006 section 12.2 and open issue 3.
- Issues: #14.

## Context

ADR-0006 section 12.1 defines when an egress enforces a profile: its dataplane is validated, runtime ready (`pot-verify`, `pot-enforce`) and acknowledged the profile's `potprof` with `ok`, or its forwarding for the VRF is the Java dataplane, so plain PolKA too reaches Java. Section 12.2 requires the headend of an enforce tunnel to know this before it forwards, without inferring it from its own dataplane, and with unknown treated as not enforceable.

The PoT algorithms already verify, per packet, the path that packet took. Whether the far end is ready to verify is a different question, a control-plane coordination problem, and this record treats it as one. Active probes are kept as an optional future OAM tool (section 8), not as a prerequisite for a tunnel.

## What freeRtr offers today

Inspected in the source before proposing anything:

| Mechanism | Where | What it can do for this problem |
| --- | --- | --- |
| LSRP, freeRtr's link-state protocol | `rtrLsrp`, `rtrLsrpData` | Each router floods one record of `key=value` text: router ID, hostname, addresses, networks, neighbours, segment routing and BIER indexes, flex-algo, sequence, age (`time`), uptime. **Unknown keys are ignored** by the parser, so new keys are compatible with routers that do not know them. Records are refreshed and aged. An optional `database-password` authenticates each record with SHA-512 and SHA3-512 over password, record and password (a shared domain secret, not HMAC). |
| PCEP | `clntPcep`, `servPcep`, `packPcep` | Only stateless path requests and replies are implemented. The codec knows the stateful messages (report, update, initiate), but nothing uses them; orchestration over PCEP would mean implementing a stateful PCE and new objects. |
| Telemetry | `cfgSensor`, `servStreamingMdt`, `clntTelemetry`, `servPrometheus`, `servSnmp` | A sensor runs a CLI command and exports its table (gRPC streaming dial-out, Prometheus, SNMP). Any `show` output can be exported without a new protocol. |
| Management | SSH and telnet CLI, `servHttp`, SNMP | Configuration and show commands remotely; no NETCONF or RESTCONF. |
| Local PoT state | `potstate` (ADR-0006 section 5), `cfgPotProf` | Tells the egress itself whether its own dataplane installed a profile; says nothing about any other node. |

## Decision drivers

- the egress is the only node that knows whether it enforces; any mechanism carries the egress's own statement to the headend, never a guess;
- every statement is bound to the profile, algorithm, epoch and routeID, and has a validity that expires;
- activation is egress first, headend last; withdrawal is headend first, egress last;
- loss of the mechanism ends in "not enforceable", never in plain forwarding;
- nothing changes for traditional PolKA, dataplanes or algorithms.

## 4. Egress-local enforceability (common to every alternative)

Each egress computes, per installed profile, a local state from ADR-0006 section 12.1: `enforceable`, or `unenforceable` with its reason (`not-validated`, `not-ready`, `no-ack`, `ack-fail`, `routeid-conflict`, `unresolved`, `dataplane-terminates-polka`). It is shown by a new command, `show polka pot enforceability`, and kept with the time of its last change. This uses only local information, the potstate acknowledgements included, and is what every alternative below transports. Because it adds no protocol, it is part of #14 now.

## Alternative A: control-plane orchestration

An orchestrator outside the routers coordinates the egresses and headends.

- **Collection.** The orchestrator reads each egress's state from `show polka pot enforceability`, through a telemetry sensor (pushed) or the CLI over SSH (pulled).
- **Activation.** The orchestrator writes a confirmation into the headend's configuration, for example under the profile: `egress-confirmation <egress> epoch <n> routeid <hex> valid-until <time>`. The headend activates the enforce tunnel only while a confirmation exists that matches its own profile, epoch and routeID, and has not expired.
- **Ordering.** The orchestrator activates a headend only after the egress reports `enforceable` for that profile and epoch (egress first, headend last). To withdraw, it removes or lets the confirmation expire at every headend, waits until each headend reports the tunnel inactive, then withdraws at the egress (headend first, egress last).
- **Validity and expiry.** Each confirmation carries an absolute expiry, so the orchestrator must refresh it. An expired, missing or mismatching confirmation is unknown, so not enforceable, and the tunnel's traffic is dropped.
- **Authentication and stale state.** Transport authentication is SSH (keys, accounts), and changes go through the router's configuration and its logging. Binding to epoch and routeID makes a confirmation useless for a different path or epoch; expiry bounds how long a stale one can live.
- **Failure recovery.** If the orchestrator stops, confirmations expire and enforce tunnels stop forwarding: safe, but an availability risk that grows as the validity shrinks. A restarted orchestrator rebuilds its view from the egresses and re-confirms.
- **Reach.** Independent of the IGP, the domain and the dataplane, so it also works between domains and with OSPF or IS-IS today.
- **Cost.** In freeRtr: the confirmation object and its expiry at the headend, and the show command (small). Outside: a new orchestrator, its availability and its credentials (moderate to large, and an operational dependency). A2, using PCEP for the same exchange, needs a stateful PCE and new PCEP objects: large, not recommended now.
- **Limitations.** A central dependency; reaction time bounded by polling or telemetry intervals; trust concentrated in the orchestrator's credentials.

## Alternative B: distributed advertisement in LSRP

Each egress floods its enforceable profiles in its own LSRP record; each headend reads the record of its tunnel's egress.

- **Advertisement.** New keys in the record, ignored by routers that do not know them: `pot=1`, and per profile in `enforceable` (or `withdrawing`) state `potegress=<profile>,<alg>,<epoch>,<routeid>,<state>`. An egress advertises a profile only while section 4 says `enforceable`.
- **Lookup.** The headend finds the record of the router that originates its tunnel destination (the same LSRP data it already uses to resolve the tunnel), and activates the enforce tunnel only if that record holds a matching profile, algorithm, epoch and routeID (equal to the routeID the headend sends) in state `enforceable`.
- **Ordering.** Activation is egress first by construction: the advertisement exists only after the egress verifies. To withdraw, the egress first advertises `withdrawing` and keeps verifying for a hold time longer than flooding plus the headend's reaction (proposed: twice the LSRP refresh interval). Headends deactivate as soon as they see `withdrawing` or no entry; only after the hold time does the egress remove its verifier and its advertisement (headend first, egress last).
- **Validity and expiry.** LSRP ages and refreshes records; a record that ages out, a lost adjacency, or a sequence regression leaves the headend without an entry, which is unknown, so not enforceable.
- **Authentication and stale state.** Advertisements are only trusted from an authenticated record: `database-password` becomes mandatory wherever PoT enforcement relies on LSRP, and an unauthenticated record counts as unknown. Binding to epoch and routeID protects against stale entries after a change. The shared domain secret is a limitation: any router holding it can speak for any egress (the same trust model as LSRP routing itself).
- **Failure recovery.** An egress that restarts advertises again once its dataplane acknowledged and section 4 holds; until then its headends drop. A headend that restarts reads the current records.
- **Reach.** One LSRP domain. OSPF and IS-IS would need their own extensions (for example router-information style opaque data), each a separate decision; inter-domain is out of reach.
- **Cost.** All in Java: record keys, parsing, the headend lookup and state machine, the hold time (moderate). No external component, no dataplane change.
- **Limitations.** Flooding delay in both directions; record size grows with the number of profiles per egress; limited to the IGP domain; the shared secret.

## Comparison

| | A: orchestration | B: LSRP advertisement |
| --- | --- | --- |
| source of truth | egress state (section 4) | egress state (section 4) |
| transport | telemetry or CLI, plus headend configuration | LSRP flooding |
| activation and withdrawal order | enforced by the orchestrator | by construction, plus the `withdrawing` hold time |
| expiry | explicit validity in each confirmation | LSRP ageing |
| authentication | SSH and configuration access | LSRP `database-password` (mandatory) |
| failure of the mechanism | confirmations expire, tunnels drop | records age out, tunnels drop |
| reach | any IGP, inter-domain | one LSRP domain; OSPF and IS-IS later |
| new protocol elements | none on the wire; one headend configuration object | new LSRP keys |
| central dependency | yes | no |
| dataplanes and algorithms | independent | independent |
| implementation cost | small in freeRtr, moderate to large outside | moderate, Java only |

## Recommendation

Build the headend on one abstraction, an **egress confirmation** bound to the egress, profile, algorithm, epoch and routeID, with an expiry, and activate an enforce tunnel only while a valid confirmation matches. Two sources may produce it:

1. **B, LSRP, first:** in an LSRP domain it is distributed, native to freeRtr's architecture, needs no central component, and has its own ageing and authentication.
2. **A, orchestration, second:** through a headend configuration object, for networks without LSRP and between domains, using the same confirmation rules.

Without a valid confirmation the tunnel is not enforceable and its traffic is dropped, never sent as traditional PolKA. Monitor profiles are not gated: they never drop, and section 12.2 of ADR-0006 applies to enforce.

## Consequences

- #14 implements now only section 4 (egress-local state and its show command).
- After approval: the confirmation abstraction and the B source (LSRP keys, headend lookup, withdrawal hold time), then the A source; every PoT self-test with enforce tunnels to another node gains its egress confirmation; tests cover expiry, withdrawal order, unauthenticated records, epoch changes and restarts.
- Traditional PolKA, dataplanes and algorithms are unaffected.

## Alternatives considered

- **An active probe in the tunnel (BFD-like).** Kept as an optional future OAM tool: it also checks the path, but makes every tunnel depend on a new packet format and its timers, while the problem is coordination between control planes.
- **Operator statement alone.** Not reliable: it states, it does not check.
- **A separate signalling session between headend and egress.** A new protocol with its own lifecycle, for less than LSRP already floods.
- **Egress-only enforcement.** Does not meet ADR-0006 section 12.2.

## Open points for the review

1. Approve the confirmation abstraction and the order B, then A.
2. Make `database-password` mandatory for LSRP-based confirmations.
3. The withdrawal hold time (proposed: twice the LSRP refresh interval) and the confirmation validity for A.
4. Epoch rollover: ADR-0006 section 10 accepts one epoch per profile, so headends switching after flooding see `stale-epoch` drops for the flooding time. Optionally, an egress could verify both epochs while it advertises the change; that would amend section 10.
