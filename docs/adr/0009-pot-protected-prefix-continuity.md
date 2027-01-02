# ADR-0009: Protected prefixes stay closed through withdrawal, reconvergence and resynchronisation

- Status: **accepted** (2026-12-23, review in PR #70), with the decisions in "Decided in review".
- Implementation: phase 1 (reproduction, no change to forwarding) merged in PR #71, evidence in `docs/research/pot/evidence/adr-0009-phase1/`; phase 2 (Java) merged in PR #73, see "Phase 2 implementation notes"; phase 3 (dataplanes) merged in PRs #77 (C engines, p4xdp), #79 (BMv2) and #80 (Tofino), see "Phase 3 implementation notes"; phase 4 (TC-HET) merged in PR #85, see "Phase 4 implementation notes". All four phases are merged. Each phase of "Plan, with gates" is its own pull request, merged only after the maintainer's approval.
- Date: 2026-12-23
- Issues: #67 (found in #61, B3 on BMv2); relates to ADR-0006 sections 4 and 10, ADR-0008
- Scope: CRC4EVER only. Java and every dataplane that installs `potroute`: the p4emu engines (pcap, dpdk, xsk, udp), p4xdp, BMv2, Tofino

## Context

A PoT-protected destination is protected only while its route points at a PoT tunnel. ADR-0006 section 4 already closes one gap: on **installation**, Java punts the prefix (`myaddr_add`) before it sends `potroute_add`, so no less specific route can carry the traffic while the dataplane decides. Nothing equivalent covers **withdrawal**.

**Verified in the code** (`servP4langConn.doRoutes`, integration/pot d6609e98e6):
- **Neighbour known:** when the PoT route leaves the routing table, Java sends `potroute_del`. The dataplane removes the entry.
- **Neighbour unknown:** this is the case right after a reconnection, while the neighbour table is rebuilt. Java sends the generic `myaddr_del <prefix> -1 <vrf>`. It is not a PoT message.
- **Ownership:** every dataplane deletes by key, whatever the entry is:
  - the p4emu engines: `tree_del` on (vrf, prefix), `misc/forward/p4emu_msg.h`;
  - p4xdp: `bpf_map_delete_elem`, `misc/forward/p4xdp_msg.h`;
  - BMv2 and Tofino: the LPM entry of the key.

  So a `myaddr_del` removes a `potroute` it did not create.
- **Result in both cases:** the prefix has no entry, and the longest-prefix match falls to whatever is left. A default route, an aggregate or a legacy PolKA tunnel then forwards the traffic **without** proof of transit. If that route leads somewhere that is not a PoT egress, `enforce` never sees it.
- **Java's own forwarding follows the same table.** It has the same window. This is inferred from the code and not tested yet.

**Observed (B3).** After every reconnection, BMv2 received `myaddr4_del 2.2.2.203/32` and `myaddr6_del 4321::203/128`, in the burst that also deletes every tunnel interface address. Java reinstalled `myaddr` and `potroute` about 1 s later. The B3 topologies have no covering route, so the packets were dropped, and the captures show 0 unprotected packets. That is a property of the topology, not a guarantee.

**Other ways into the same window:**
- a PoT tunnel that really goes down;
- a profile that becomes unresolved;
- an operator change of the route;
- a dataplane restart, before Java has reinstalled it.

## Decision

### 1. Protected prefixes are declared

A **protected prefix** is a (VRF, prefix) that must leave a headend only through PoT. The set is derived from the configuration, never from the current routing state, so it survives a tunnel that is down or never came up:
- every static route whose target is a PolKA tunnel with a `pot-profile`, which is how a PoT route is made today (ADR-0005, ADR-0008 section 1).

There is no explicit `polka pot protect` configuration command for now (decided in review). Prefixes reached through other means are not protected by this ADR; a command for them needs a later decision.

`show polka pot protect` lists the set, the profile and the current state of each prefix (section 2).

### 2. The invariant

For every protected prefix P in VRF V and every dataplane D of V, at every moment D holds for P exactly one of:
1. **offload:** a `potroute`;
2. **software path:** a punt to Java (`myaddr`, ADR-0006 section 4 outcome 2), where Java applies the same PoT policy itself;
3. **drop:** a `droproute`.

P is never absent from D, and never covered by a plain, legacy PolKA or labelled route.

Java's own forwarding follows the same invariant. While P has no usable PoT route, a **guard route** is selected for P in V's table: a discard route for P installed with the worst administrative distance. It is more specific than any covering route, and less preferred than the PoT route. Java software therefore drops P exactly when it has no PoT path. On export, the guard route becomes outcome 2 or 3 (section 4).

### 3. Ownership of a dataplane key

Each (VRF, prefix) key in a dataplane has one owner, the kind of entry Java installed. Java tracks it per connection, for the keys of protected prefixes:
- **Replacing:** a change of kind for a protected key is always a replacement on the same key (`_mod`, or an add over the existing entry). It is never a delete followed by an add.
- **Deleting:** a delete uses the message of the kind installed (`potroute_del`, `myaddr_del`, `droproute_del`). For a protected prefix, a delete is only sent when P leaves the protected set (section 1). Otherwise the entry is replaced by a punt or a drop.
- **Defence in depth in the dataplanes:** a delete whose kind does not match the installed entry is refused and counted, with a log line. This applies to `myaddr_del` on a `potroute`, and `potroute_del` on a punt. With section 3 correct in Java this never happens, so the counter is a regression detector. For the C engines this needs the entry kind in the delete path (`command` in `route4_ntry`); for p4xdp, BMv2 and Tofino, a read of the installed action before the delete.

### 4. Update ordering

- **Withdrawal** of a PoT route for protected P: first the replacement on the same key (punt when the software path is available, a drop otherwise, as ADR-0006 section 4 defines it), then nothing. The `potprof`, `potkey` and `potport` withdrawals of ADR-0006 section 10 follow afterwards, unchanged.
- **Neighbour not known yet** (reconnection, a neighbour that left): a protected P is exported as punt or drop, never deleted. This replaces the `myaddr_del` of today's path for those keys.
- **Reconnection and dataplane restart:** after the new `capabilities` line, the punt or drop of every protected prefix of the connection is sent **before any other route** of the VRF. Then installation proceeds as in ADR-0006 section 10, and each `potroute` replaces its punt once acknowledged. A dataplane that restarts has empty tables, so nothing covers P before its guard arrives. The guard is sent first, so no covering route can arrive before it.
- **Profile unresolved or policy off:** same as withdrawal.

### 5. Software path and policy

- **Under the guard,** Java applies the profile's policy to P:
  - with a usable PoT path elsewhere (another tunnel), Java encapsulates (outcome 2);
  - without one, the packet is dropped and counted under `enforce` and `monitor` alike. ADR-0006 section 4 allows `monitor` to deliver a packet that was verified and failed, never one that was not verified at all.
- **No unprotected fallback** (decided in review): there is no option that lets traffic to P take a covering route while no PoT path exists. A protected prefix without a PoT path is punted or dropped, never forwarded plain.

### 6. Visibility and counters

- **Per protected prefix and dataplane:** the state (offload, software, drop) and the reason (`withdrawn`, `no-neighbour`, `reconnected`, `restart`, `unresolved`, `operator`).
- **Counters:** `guard-drop` and `guard-punt` per protected prefix. Each dataplane counts `ownership-refused` when it refuses a delete of the wrong kind.
- **Logs:** a line on every change of state.

## Regression tests (required before merge of each phase)

Every test runs with a **covering route present**: a default route and an aggregate pointing at a legacy PolKA tunnel or plain IP next hop. Every test checks by captures at every dataplane port, as TC-HET and B3 do. The result must be 0 packets to P leaving the headend without proof of transit, at any time:
1. **PoT tunnel down, then up:** P dropped or punted and counted, never forwarded plain, back to offload after recovery.
2. **Operator changes of the PoT route:** while the static route moves to another PoT tunnel or profile, the guard holds P and no packet leaves plain. When the operator removes the static route, P leaves the protected set (section 1): the covering route applies, and the change is logged.
3. **Controller reconnection** (the B3 phases `agent-kill`, `ctl-clear`, `partition` for every dataplane), with a covering route: the protected keys never disappear, as captures and the dataplane's entry dump show.
4. **Dataplane restart** (`switch-kill` for BMv2 and Tofino, process restart for the engines): the guard is the first route installed for the VRF.
5. **Ownership:** a scripted controller sends `myaddr_del` and `droproute_del` for a key holding a `potroute`, and `potroute_del` for a key holding a punt. The entry stays, `ownership-refused` grows, and frames prove it for each backend.
6. **Java software path:** the same scenarios with Java forwarding (`mpls-polkapot*` style self-tests).
7. **Unchanged behaviour:** prefixes not protected, legacy PolKA, mPolKA and every existing test (`p4lang-rout18*`, `mpls-polka*`, `p4lang-polkapot*`, TC-HET 01 to 25) give identical results.
8. **Monitor vs enforce** under the guard: dropped in both (section 5); no packet to P leaves plain in either mode.

## Plan, with gates

Each phase is its own pull request into `integration/pot`, merged only after the maintainer's approval.
1. **Reproduction (evidence before any change).** Tests 1, 3 and 5 with a covering route, on Java, one C engine and BMv2. They are expected to show unprotected packets today, and that evidence is kept, as in ADR-0008 phase 1.
2. **Java:** protected set, guard route, ownership tracking, reconnection order, counters and `show` output. Tests 1 to 4, 6, 7, 8 on Java and every existing dataplane, unchanged.
3. **Dataplanes:** the ownership check (test 5), one pull request per backend family: the C engines with p4xdp, BMv2, Tofino.
4. **TC-HET:** the covering-route variants of the heterogeneous chains.

## Consequences

- **The guarantee:** the protection of a destination no longer depends on the routing state of the moment.
- **The cost is availability:** a protected destination without a PoT path is unreachable through the dataplane: it is punted to Java when a software path exists, and dropped otherwise. There is no fallback to unprotected forwarding.
- **No new message and no wire change.** Ownership checks are added to existing delete paths, and the guard uses existing messages (`myaddr`, `droproute`). The Common Message API changes only in semantics: a delete must match the kind installed. ADR-0006 gets a note.
- **Java:** the export code gains a per-connection record of protected keys. The reconnection gains one ordered step.

## Alternatives considered

- **B. Make before break only:** `potroute_mod` instead of delete and add when only the next hop or routeID changes. It narrows the reconnection window but does not cover a real withdrawal or the neighbour-unknown path. It is kept as a refinement inside section 4, not as the decision.
- **C. Dataplane memory:** the dataplane keeps a protected key after its deletion. Rejected: the dataplane would decide policy that belongs to Java, the state would differ per backend, and a restarted dataplane would forget it.
- **Derive the set from the last installed `potroute`:** this is routing state, which a restart or a reconnection loses exactly when it is needed. Rejected in favour of configuration (section 1).
- **Drop everything without a PoT path in the VRF:** this protects more than the operator asked for and breaks legacy traffic. Rejected.

## Phase 2 implementation notes

How the Java phase implements the decision, and where it refines the text above:
- **Guard distance.** Section 2 says "the worst administrative distance". The guard takes instead the distance right after its static route (the static route's distance plus one, at most 254). It still loses to the PoT route whenever that is usable. It also wins over any other route of exactly the same prefix with a worse distance, which "the worst distance" would have let through as plain IP.
- **The set.** It is computed from each VRF's static routes when the table is computed (`potGuard`, `ipFwd.potGuarded`). A static route counts when it names a PolKA tunnel with a `pot-profile`, or a next hop in the subnet configured on one. Recursive static routes (`recurigp`, `recurbgp`, `recurvpn`) are not protected.
- **Policy off.** A static route into a tunnel whose profile is `policy off` is not selected, so its guard holds the prefix (section 4). Before phase 2 that route forwarded plain PolKA.
- **Punt, never drop.** Every p4lang dataplane has a CPU port, so the replacement is always a punt (`myaddr`). Java drops under the guard and counts `guard-drop`. The punted packets are not counted apart (`guard-punt`): they are the ones Java drops.
- **Ownership** is recorded only for protected keys, per connection: `pot` after a `potroute`, `punt` after a punt, with a reason (`installed`, `withdrawn`, `unresolved`, `no-neighbour`, `reconnected`, `software not-offloaded`). A `potroute` over a punt is sent as an add, as ADR-0006 already did; a punt over a `potroute` as `myaddr_mod`.
- **Moving a protected route.** The set comes from the configuration, so the prefix must keep a static route into a PoT tunnel throughout the move. A static route is identified by its VRF, distance and prefix, not by its next hop (`ipFwdRoute.compareTo`). Configuring the same prefix and distance with a new next hop therefore replaces the route in one step, and the prefix stays protected: test 2 moves it that way. The old route must not be removed afterwards: `no ipv4 route` (or `ipv6`) with the old next hop removes the route that replaced it, and the prefix leaves the set. Removing the old route before adding the new one also makes the prefix leave the set for that moment. A move with a different distance adds a second route, and the old one can then be removed (inferred from the code, not tested).
- **Not covered by this phase.** The dataplanes still deleted by key (closed by phase 3), so test 5 still recorded the gap. TC-HET had no covering-route variant yet (added by phase 4, PR #85). It has not been tested whether `redistribute static` advertises a guard route.
- **BMv2 without a controller (phase 3).** With covering routes, the BMv2 resilience phases (`res`) fail, so `p4lang-polkapot04` runs without them in CI. In `ctl-clear` and `partition`, `forwarder.py` removes its PoT state when the controller leaves (teardown, idle timeout) and keeps the routes, so the covering route carries the protected prefixes as plain IP (10 packets per phase in CI run 51521016778). Java cannot help while it is disconnected; what BMv2 leaves in place of the PoT entries is a dataplane decision for phase 3. The C engines exit when the connection closes. After `switch-kill`, IPv4 to the protected prefix also stayed down until the next reconnection, cause unknown: issue #74. Both were closed in phase 3: #74 was a duplicate of #72, fixed in PR #76, and the `res` phases run again since PR #79.

## Phase 3 implementation notes

The ownership check of section 3, one pull request per backend family: the C engines and p4xdp (PR #77), BMv2 (PR #79), then Tofino.
- **Rule.** On a key holding a `potroute`, only `potroute_del` deletes; on a key holding a punt, `potroute_del` does not. Any other delete is refused: the entry stays, the engine counts `ownership-refused` and logs `pot: <message> on a key holding a potroute|a punt refused, ownership-refused <n>`. It applies to the deletes of `myaddr`, `route`, `labroute`, `vpnroute`, `srvroute`, `polroute`, `mpolroute` and `droproute`, both families. An add or a change replaces the entry as before (section 3: a change of kind is a replacement on the same key).
- **Answer.** A refused `potroute_del` is answered `potstate ... fail ownership-refused`, so Java shows it in `show polka pot install` (state `failed`). The other deletes have no answer in the Common Message API; the count reaches Java only through the engine log. No new message (section "Consequences").
- **The engine's own fallback punt.** When a dataplane refuses a `potroute`, it punts the key itself (fail closed, ADR-0006 section 4). That punt stands for the refused `potroute`, so `potroute_del` still removes it; it is marked as such (C engines: `potLen` -1 in the entry; p4xdp: its own kind in the user process's record). A punt Java installed (`myaddr`, the guard) is never removed by `potroute_del`. A `potroute_del` that fails validation keeps its validation answer, and its fail-closed path (ADR-0006 section 4: a refused deletion removes the key) obeys the same rule: it removes a `potroute` or the dataplane's own punt, never Java's punt, and counts the refusal. Until PR #82 it removed any punt; Java never sends a malformed `potroute_del`, so this was a gap in the defence, not a leak seen in a test.
- **C engines** (`p4emu_msg.h`, shared by p4pcap, p4dpdk, p4xsk, p4udp): the kind is the entry's `command` in the route tree, read by an exact-key walk before `tree_del`.
- **p4xdp** (`p4xdp_msg.h`): an LPM trie map cannot return the entry of an exact key, so the user process keeps the kind of every key holding a `potroute` or a punt, updated with each route add and delete of the maps.
- **BMv2** (`forwarder.py`): the forwarder keeps the owner of every key it was told about: `pot`, the controller's punt, or its own fallback punt. The route messages that are not `potroute` pass through one check before they are applied; a refused one is logged and skipped, the forwarder stays connected (before, a delete it could not complete could end it).
- **BMv2, a lost controller** (decided in review): on the connection's close and on the idle timeout, `forwarder.py` expires the lease, replaces each `potroute` by a drop on its key (`act_ipv4_fib_discard`, `act_ipv6_fib_discard`) and removes the other PoT entries. The drop stays until the controller sends the key again (its guard first, then the `potroute`). Limits: a key that left the protected set while the controller was away keeps its drop until the switch restarts (fail closed); a forwarder killed without cleanup leaves its `potroute` entries, which the pipeline drops once the lease expires, as before.
- **Tests.** Test 5: `misc/pot/ownership.py` on p4udp (four refused deletes, IPv4 and IPv6, then the matching delete removes the entry; `potroute_del` on Java's punt, valid and malformed), and the `pot ownership` checks of `p4xdpvec.bin` on the eBPF program (BPF_PROG_TEST_RUN, CI only: it needs root). Every other p4lang test must leave the engine logs without `ownership-refused`, since Java never sends a delete of the wrong kind.
- **BMv2 tests.** `misc/p4bmv2/test/polka/test_pot.py` section H (test 5, including a malformed `potroute_del` on Java's punt, and the lost controller; phase 1 asserted the gap there), and the `res` phases of `p4lang-polkapot04` end to end again (tests 3 and 4 with covering routes; they were off while the lost controller leaked, #74).
- **Tofino** (`rare/api/pot.py`, `bf_forwarder/message_loop.py`): the owner record and the check of BMv2, before the route messages reach the generic writer of `rare/`. That writer adds with `entry_add`, which fails on a key that exists, and changes with `entry_mod`, so an add on a key that already has an owner leaves the owner as it is; only `myaddr_add` over the forwarder's own fallback punt makes it the controller's (the same entry). On the connection's close and on the idle timeout, the forwarder expires the lease, replaces each `potroute` by a drop on its key (`act_ipv4_fib_discard`, `act_ipv6_fib_discard`) and removes the other PoT entries, as BMv2 does, with the same limits. A new forwarder clears every table at startup, the drops included, before the controller sends the keys again.
- **Tofino tests.** `tools/tofino-model-test/test_pot_tofino.py` on `tofino-model` (run by hand with `run_pot.sh`, not in CI: it needs about 200 huge pages and an hour): section O (test 5: three refused deletes on an IPv4 `potroute` and two on an IPv6 one, each still encapsulated and counted once; `potroute_del` refused on the controller's punt, malformed or not; the forwarder's own punt removed by `potroute_del`), and E3/E4 with a covering route: after the connection closes, the `potroute` key drops, never forwarded plain and never punted. Run on the Tofino 1 PoT profile (`c-polka-pot.sh`): every section passed, O 15/15 and E 17/17 included. Section R (switch restart) failed twice and passed on the third run, with the same code. In the failed runs, `tofino-model` took its ports down when `bf_switchd` was killed and refused the restarted `bf_switchd`. The forwarder exits there without reaching the new code, and R passed 13/13 with the code before this change. The Tofino 2 profile was not run for this change.
- **Not covered here.** The C engines exit with their control connection, so a lost controller leaves them nothing to delete.

## Phase 4 implementation notes

The covering-route variants of the heterogeneous chains (TC-HET), generated by `misc/pot/genhet.py` like the other `p4lang-polkahet*` tests.
- **Tests.** `p4lang-polkahet32` to `37`, one per dataplane at the headend: pcap, dpdk, xsk, xdp (the chain of polkahet01), BMv2 (the chain of polkahet20) and Tofino 2 (the chain of polkahet26). Each runs a PoT path from that headend to an egress of another implementation, with transit nodes between them where the chain allows.
- **Covering route.** An aggregate of the measured destination, 3.3.3.0/24 and 4321:3::/32, by plain IP next hops at every node from the headend to the destination. If the protected /32 and /128 lost their key at the headend, this route would deliver them plain. It is a plain IP aggregate only; the variant through a legacy PolKA tunnel is not generated.
- **Measured phase.** As in every TC-HET test: PoT on every hop, checked hop by hop against `potref.py` by `pothop.py`.
- **After phase** (after the end marker), with the covering route present:
  - test 1: the headend's PoT tunnels go down. The pings get no reply, Java counts `guard-drop`, and the dataplane holds the key as a punt (`kind=punt reason=withdrawn`). The tunnels come up again and the `potroute` is back;
  - tests 3 and 4: `clear p4lang p4` on the headend's controller, then `p4veth.sh` (`P4VETH_RESTART`) restarts the dataplane: a new process for the C engines and p4xdp, a new switch and forwarder for BMv2 and Tofino. Traffic is sent through the reconnection without checking its replies, and the reconnection is counted (`reconn`). The `potroute` is installed again, with no `no-ack` or `stale`. On the Tofino headend (`p4lang-polkahet37`) the dataplane starts cold again (model, `bf_switchd` and forwarder), so the gate waits `TOFINO_START_MS` first. That takes the test past 5 minutes. The freeRtr tester schedules `reload in 5` on every router at boot, so every router first moves that reload to 15 minutes. PR #85 had left tests 3 and 4 out of polkahet37 after two CI runs failed there. The cause was this scheduled reload (#83): every router stopped 5 minutes into each try, before the gate. It was not Tofino;
  - the egress counts no `fail`, `route-mismatch` or `missing`.
- **The check.** The test asserts that no measured frame crosses the protected region as plain IP in the after phase either. `pothop.py` makes this check on the captures of every dataplane port; the flows are planned with `"phase": "after"`. Punts to the controller are not checked in the after phase: a dataplane that restarts may punt the legacy PolKA replies until it has its tables again.
- **Results.** CI run 51834485164 (PR #85, head `ff29df6bef`): all 37 TC-HET tests pass the tester. `pot-expect` passes all 37 (polkahet32 to 37: 159, 132, 132, 159, 141 and 140 checks). `pothop.py` finds no problem on polkahet32 to 37, in the measured and after phases. Negative check, run by hand on the artifacts of an earlier run: widening polkahet33's after-phase region to a link where the traffic is plain IP made `pothop.py` report 130 plain crossings, so the after-phase check does detect a leak.
- **CI gate.** The TC-HET step had run `pot-expect` through `tee` under `bash -e`, without `pipefail`, so a failed expectation did not fail the job. PR #85 sets `pipefail` there. The same pattern in the `mpls-polkapot` step is #86.
- **Not covered.** Test 2 (operator moves) and test 8 (monitor) are covered by `p4lang-polkapot05` and `06`, and on Java by `mpls-polkapot16`–`18`; the Java headend by `mpls-polkapot16`. They are not repeated here. Before #84 the p4xdp program stayed attached while its user process restarted, so the key kept its stale `potroute` through the window. Since PR #89, p4xdp attaches through a `bpf_link`, and its program goes with the process (`misc/pot/p4xdp-exit.sh`, CI run 51916826685). Through a restart (polkahet35) its interfaces have no program until the new process attaches one, with new maps.

### After a reconnection: 5 to 15 s under the guard (expected, #103)

After every reconnection of a headend's dataplane, Java's PoT route of each protected prefix goes away for a while, and the guard holds the prefix. This is expected behaviour (maintainer decision, 2027-01-01, #103).
- **Cause.** `servP4langConn.doNegot()` takes the exported ports down until the dataplane reports them up. The lsrp neighbors go down with them, and the route to the PolKA tunnel's target goes away. `clntPolka` checks its route every 5 s, and only a configuration change wakes it sooner. The first check without a route takes the tunnel down, and the PoT route leaves the table. The tunnel comes up at the first check after the IGP has reconverged.
- **Length.** The IGP reconvergence, rounded up to the next 5 s check: always a multiple of 5 s. CI run 53184214230 (diagnosis PR #105, polkahet16–19) saw 5, 10 and 15 s. In polkahet17 the IGP was back 3.6 s before the check that brought the tunnel up.
- **Protection.** During the whole gap the prefix is punted to Java, never forwarded plain. A `potroute` sent by the new connection just before the withdrawal can get its answer after it, and `potInstall` counts that answer as `stale` (#99). So the reconnecting headend's `stale` is not checked in polkahet16–19 (#101).
- **Not changed.** Making `clntPolka` react to routing-table changes would shorten the gap by up to 5 s, but it changes upstream tunnel code for every PolKA tunnel. It is not pursued for now.

### A dataplane that loses its controller (decided)

ADR-0006 section 10 says a dataplane that loses its control connection removes every PoT entry, routes included. For a dataplane that keeps forwarding without its controller (BMv2, Tofino), removing a `potroute` leaves its key to a covering route: the leak of CI run 51521016778 (`ctl-clear`, `partition`). That contradicts section 2 of this ADR (P is never absent). Decided (see "Decided in review"): on control loss a `potroute` is replaced on its key by a drop, never deleted; the other PoT entries are removed as ADR-0006 says. BMv2's pipeline already drops a `potroute` packet without a current lease; the BMv2 and Tofino pull requests of this phase change the forwarders' teardown and idle timeout accordingly.

## Decided in review

- **Default replacement: punt.** When the software path exists, the replacement for a protected prefix without a usable PoT route is a punt to Java, which applies the same PoT policy at software rates. A drop is used only when there is no software path. This is the rule sections 2 and 4 already state, and the one ADR-0006 section 4 uses for refused routes. (Maintainer decision, 2026-12-23, PR #70.)
- **No explicit `protect` command for now.** The protected set is only the implicit one of section 1. (Maintainer decision, 2026-12-23, PR #70.)
- **No `unprotected-fallback` opt-in.** Section 5 has no path that forwards a protected prefix plain. (Maintainer decision, 2026-12-23, PR #70.)
- **A dataplane that loses its controller keeps each `potroute` key as a drop.** This refines ADR-0006 section 10 for the routes: a backend that keeps forwarding without its controller (BMv2, Tofino) replaces each `potroute` by a drop on the same key instead of deleting it, so no covering route takes the prefix; the other PoT entries are still removed. (Maintainer decision, 2026-12-24, PR #77.)
