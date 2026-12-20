# ADR-0006: Proof of transit in the Common Message API

- Status: proposed. Decisions A, B and C were approved by the maintainer on 2026-12-20 and are written into sections 4, 5 and 6; the maintainer's mandatory requirements of the same day are sections 8 to 11. The record becomes accepted when its pull request is merged; the open issues at the end stay open until decided.
- Date: 2026-12-20
- Issues: #14 (Java messages and shared engine), #15 (DPDK), #16 (XDP), #17 (Tofino). Review gate: no native code before this record is integrated.

## Context

freeRtr separates a distributed Java control plane from interchangeable dataplanes ("FreeRouter in a Nutshell", Figure 1). The Java process talks to every dataplane over one text protocol, the Common Message API (`servP4lang`/`servP4langConn` on the Java side):

- the dataplane opens with `platform`, `capabilities <tokens>`, `portname`, `cpuport`, the id ranges and `nomore`;
- Java sends table updates as `<table>_<add|mod|del> <args>`;
- the dataplane reports counters as `<table>_cnt <args>`.

The same vocabulary is implemented by the shared C engine (`p4emu_tab.h`, `p4emu_fwd.h`, `p4emu_msg.h`, built into the `p4full`, `p4huge`, `p4dbg`, `p4nocr` and `p4tiny` profiles and linked with the `p4pcap`, `p4dpdk`, `p4raw`, `p4map`, `p4xsk`, `p4urng`, `p4udp`, `p4bench` and `p4min` shells), by XDP (`p4xdp_msg.h` and BPF maps), by BMv2 (`forwarder.py`) and by Tofino (`bf_forwarder.py`, `rare/`).

PolKA already uses it: `polkapoly` installs a port's CRC16 polynomial, `polkaidx` maps a decoded index to a next hop, and `polroute4/6` encapsulates at the headend (engine route command 9). The polynomial is also the CRC4EVER node identifier, so a CRC4EVER transit node needs no new routing state.

Facts from the current code that this record relies on:

- the shared engine sends an EtherType it does not handle, 0x88B5 included, to the punt path (`default:` in `p4emu_fwd.h`), and drops it when the punt budget is exhausted: it cannot forward a PoT packet as plain PolKA;
- the Java dataplane is the reference implementation of every algorithm (`potAlgorithm`), checked by the golden vectors and the independent reference `misc/pot/potref.py` (#13);
- the epoch is configured as 0 to 255 and carried in 8 bits.

## Decision

### 1. Messages, Java to dataplane

All follow the `<table>_<add|mod|del>` convention. Every message that installs PoT state carries an operation number `<op>` (section 5). Algorithm-specific values travel as opaque payloads computed by Java with `potAlgorithm` (section 6), so the dataplane needs neither the IGP nor path resolution.

| Message | Arguments | Purpose |
| --- | --- | --- |
| `potport` | `<op> <port> <alg>[,<alg>...]` | enable 0x88B5 on a port for the listed algorithms (`polka pot <algs>`) |
| `potkey` | `<op> <vrf> <profile> <alg> <epoch> <payload>` | per-profile material for transit nodes |
| `potprof` | `<op> <vrf> <profile> <alg> <epoch> <policy> <routeid> <payload>` | egress verifier; the routeID also marks the route as protected for the missing-header check |
| `potroute4`, `potroute6` | `<op>`, the `polroute4/6` arguments, then `<profile> <alg> <epoch> <init-mode> <payload>` | headend encapsulation, a new route command next to 9 and 10 |

A port without `potport` drops or punts 0x88B5 as today; it never forwards it.

### 2. Messages, dataplane to Java

| Message | Arguments |
| --- | --- |
| `potstate` | `<table> <op> <vrf> <profile> <alg> <epoch> ok` or `... fail <reason>` (for `potport`: `<table> <op> <port> - - - ok\|fail`) |
| `potport_cnt` | `<port> <transit> <ttl-expired> <malformed> <unsupported> <unknown-profile>` |
| `potprof_cnt` | `<vrf> <profile> <pass> <fail> <route-mismatch> <stale-epoch> <alg-mismatch> <missing> <disabled>` |

Java adds the dataplane counters to `show polka pot counters`, with the dataplane named.

### 3. Three separate states

Sharing the engine does not mean every backend is validated, and a validated backend may still fail to install a given profile. The states stay apart:

| State | Meaning | Decided | Allows |
| --- | --- | --- | --- |
| implementation validated | this backend passed the golden vectors, the independent vectors and the PoT self-tests for this algorithm | at build time, recorded in the repository | announcing the algorithm's token |
| runtime ready | this dataplane connection announced `pot-v1`, the algorithm token and, as needed, `pot-verify` and `pot-enforce` | per connection, from `capabilities` | sending PoT messages for that algorithm |
| profile installed | the dataplane acknowledged, with `ok`, the latest operation of every message the profile needs on this connection | per profile, per algorithm, per epoch, per dataplane connection | exporting routes that use the profile |

Validation per backend and per algorithm in the shared engine: the engine lists what it implements, each I/O shell lists what it was validated for, and only the intersection is announced. A shell that declares nothing validates nothing:

```c
// p4emu_msg.h: algorithms the engine implements in this profile
static const char *potEngineAlgs = "crc4ever-crc32c crc4ever-crc32c-rb";
// each shell; the engine provides a weak default of ""
const char *potShellValidated = "crc4ever-crc32c crc4ever-crc32c-rb";
```

A shell joins its list only in a pull request that adds its conformance and self-test results, so validating `p4pcap` does not validate `p4dpdk`. Engine profiles that lack what an algorithm needs (crypto for the HMAC PathSec profile in `p4nocr` and `p4tiny`) leave it out of `potEngineAlgs` at compile time. XDP, BMv2 and Tofino keep their own lists in their own sources.

### 4. Enforcement and software fallback (decision A)

For each PoT route and dataplane, Java chooses one of three outcomes, never a fourth:

1. **Offload** (`potroute`), when the dataplane is runtime ready for the algorithm and the profile is installed.
2. **Software path**, when the dataplane is not ready or the profile is not installed, but the packet reaches the Java dataplane, which applies exactly the same verification and policy as an offloading dataplane. This is guaranteed because Java is the reference implementation checked by the golden and independent vectors. Cases:
   - headend: the tunnel is not exported; Java encapsulates (the slice 3 guard, `p4lang-polkapot01`);
   - egress and transit on a dataplane that does not handle 0x88B5: the dataplane punts it to Java, which verifies or updates it.
3. **Drop**, when the software path is not available: the punt path is rate limited or disabled, the packet cannot reach Java, or Java does not implement the algorithm. This holds under enforce and monitor alike, as a drop route or a dropped packet: monitor allows delivering a packet that was verified and failed, never one that was not verified at all.

On the software path Java applies the profile exactly as it does today, including its policy: under enforce a failed check drops; under monitor it is counted and delivered; an unresolved profile path counts as `unresolved` and follows the policy.

Protected PolKA traffic is never downgraded to plain, unverified PolKA forwarding: a PoT route is never exported as `polroute4/6` or any plain PolKA command, and a failure in any state leads to outcome 2 or 3.

Every fallback and every drop is accounted for:

- per profile and dataplane: the current outcome (offload, software, drop) and its reason (`not-validated`, `not-ready`, `no-ack`, `ack-fail <reason>`, `stale`, `reconnected`, `capability-withdrawn`, `punt-unavailable`, `unresolved`), shown by `show polka pot capabilities`;
- counters: `software` and `fallback-drop` per profile, next to the verification counters;
- a log line on every change of outcome.

### 5. Acknowledgements (decision B)

Every installation message carries an operation number `<op>`, unique and increasing per dataplane connection. The dataplane answers each one with exactly one `potstate`, echoing `<table>`, `<op>`, and the key (`vrf`, `profile`, `alg`, `epoch`, or the port).

Java keeps, per dataplane connection and per key, the last operation it sent and its state:

| Situation | Handling |
| --- | --- |
| `ok` for the last operation, key matches | installed |
| `fail <reason>` for the last operation | not installed; outcome 2 or 3 with reason `ack-fail <reason>` |
| no answer within the timeout (default 5 seconds) | not installed, reason `no-ack`; the operation may be resent with a new number |
| answer for an older operation, or a key that does not match | ignored as `stale`, counted; it never changes the state |
| answer for an unknown operation | ignored, counted, logged |
| new epoch or other change of a profile | new operation; the profile is not installed for the new epoch until its `ok`, and the export uses the software path meanwhile |
| dataplane reconnects | every state of that connection is discarded (`reconnected`); readiness comes from the new `capabilities` line, then Java resends and waits for new answers |
| capability withdrawn (a token missing after reconnection, or the connection lost) | every route that needed it leaves offload at once (`capability-withdrawn`) |
| delete messages | acknowledged too; a route is only reported as removed after `ok` |

A dataplane must answer `fail` for any message it cannot apply in full, and must then behave as if the message had not been sent: for a PoT route that means not installed, never a partial or plain installation.

### 6. Versions and encoding (decision C)

Three version spaces are independent and must not be confused:

| Space | Where | Current | Rule |
| --- | --- | --- | --- |
| message set of the Common Message API | `capabilities` token `pot-v1` | 1 | Java sends PoT messages only to a dataplane that announced a version it supports; a later layout change adds `pot-v2`, and both sides use the highest common version |
| on-wire PoT header | 4-bit version in the PoT common header (ADR-0001) | 1 | a packet with another version is malformed and dropped |
| algorithm | one-byte algorithm ID in the header (ADR-0001), token `pot-<algorithm>` | 0x01, 0x02 implemented | a fixed body length per ID; an unknown ID is unsupported and dropped |

Canonical encoding of the message fields:

- `<op>`, `<port>`, `<vrf>`, `<profile>` (unsigned 32 bits), `<epoch>` (0 to 255): unsigned decimal, no sign, no leading zeros;
- `<alg>`: two lowercase hex digits (`01`);
- `<policy>`: `monitor` or `enforce` (an `off` profile is not installed);
- `<routeid>`: exactly 32 lowercase hex digits (16 bytes);
- `<payload>`: lowercase hex, even length, exactly the length the table below gives for the algorithm and the message, integers big endian; `-` where the table says the message carries none;
- `<init-mode>`: `static`, `random` or `sequence`.

The dataplane validates every field before applying anything: wrong count, wrong length, a character outside the alphabet, a value out of range, or a payload where none is defined (or none where one is) gives `potstate ... fail bad-<field>`, and nothing is installed. Nothing is truncated, padded or guessed.

| Algorithm | `potkey` payload | `potprof` payload | `potroute` init-mode, payload |
| --- | --- | --- | --- |
| 0x01 crc4ever-crc32c | none (`-`) | 4 bytes: expected proof | `static`, 4 bytes: seed (0) |
| 0x02 crc4ever-crc32c-rb | none (`-`) | 4 bytes: expected proof | `static`, 4 bytes: CRC-32C(profile \|\| routeID) |
| 0x10 shamir-m31 | defined by the PoT-PolKA ADR (M4) | defined by the PoT-PolKA ADR | `random`, defined by the PoT-PolKA ADR |
| 0x20, 0x21, 0x22 pathsec | defined by the PathSec ADR (M5) | defined by the PathSec ADR | `sequence`, defined by the PathSec ADR |

An algorithm's token may not be announced before its row is defined in an accepted record and its vectors exist. Secret material (Shamir shares, PathSec keys) is never logged and is masked in every show output; the p4lang channel is trusted (`security-model.md`).

### 7. Validation evidence per backend

| Step | Shared engine | XDP | BMv2 | Tofino |
| --- | --- | --- | --- | --- |
| golden and independent vectors | runner linked with `p4full`, like `p4bench` | `BPF_PROG_TEST_RUN` | `simple_switch` with a Python runner (can reuse `potref.py`) | `tofino-model`, PTF/bfrt runner |
| self-tests | `p4lang-polkapot*` per shell: `p4udp` in CI, then `p4pcap`, then `p4dpdk` on the test VM | `p4lang4.ini` | `p4lang1.ini` | hardware profile |
| acknowledgements | `potstate` for every message, including failures injected by the tests | same | same | same |
| announce | per shell, per algorithm | per algorithm | per algorithm | per algorithm and per compiled node |

### 8. Backward compatibility and coexistence

PoT is an optional extension of PolKA. Nothing in this record changes traditional PolKA:

- **Configuration:** existing configurations need no change. PoT exists only through its own commands (`pot-profile`, `polka pot`, `tunnel pot-profile`); a router without them behaves exactly as before, and a tunnel without `tunnel pot-profile` is a traditional PolKA tunnel.
- **Messages:** `polkapoly`, `polkaidx`, `polroute4/6`, `mpolkapoly`, `mpolkaidx`, `mpolroute4/6` and their counters keep their names, arguments and meaning. PoT messages are new tables, sent only to a dataplane that announced `pot-v1`; a dataplane without PoT never receives them and keeps forwarding traditional PolKA wherever it did before.
- **Packets:** PoT uses its own EtherType 0x88B5 (ADR-0001); 0x8842 packets keep their format and processing.
- **Coexistence:** traditional and PoT-protected tunnels run in the same network, through the same transit nodes, and to the same egress. The one deliberate exception is section 9: traditional PolKA whose route is protected by an active profile at its egress is refused under enforce (counted and delivered under monitor), because it is indistinguishable from a PoT packet whose header was stripped.
- **mPolKA:** unchanged. PoT does not apply to mPolKA (ADR-0004), and the missing-header check applies only to unicast PolKA (version 0); mPolKA packets (version 1) are never compared with protected routes.

### 9. Stripped headers and protected routes

A packet whose PoT header was removed arrives at its egress as plain 0x8842 with the original routeID. The egress recognises it by its route:

- **Protected route:** the pair (VRF, routeID) of an installed profile whose policy is not `off` and whose path resolves (`potprof` carries the routeID). Plain PolKA ending at the egress on a protected route counts as `missing` and is dropped under enforce, counted and delivered under monitor. This holds in Java (`potVerify.missing`) and in every dataplane that announces `pot-verify`.
- **What the routeID identifies:** the path after the headend, from the first hop to the egress, not the headend. Two headends sending over the same downstream path use the same routeID, so a traditional tunnel from any headend over a protected downstream path is refused under enforce. Traditional and protected traffic to the same egress must use different paths, or the profile must be in monitor. This is the downgrade protection shown by `mpls-polkapot08`.
- **Several profiles with the same routeID** in one VRF (the same path, different profile IDs) are allowed: PoT packets are matched by profile ID. For plain PolKA, every matching profile counts `missing`, and the packet is dropped if any of them is in enforce: the strictest policy wins and the result does not depend on configuration order. Different paths give different routeIDs; Java reports a configuration where two different resolved paths in one VRF give the same routeID as `routeid-conflict` and treats both profiles as unresolved, so an accidental CRT coincidence cannot silently protect, or unprotect, the wrong route.
- **Transit nodes** cannot strip a header by accident: a node without `potport` cannot parse 0x88B5 and punts or drops it (section 4). A header can only be stripped deliberately, and that is detected at the egress as above.
- **Java today** takes the first matching profile in `potVerify.missing` and does not detect `routeid-conflict`; both rules above are implemented in #14, with tests, before any dataplane implements `potprof`.
- **An egress whose dataplane does not implement PoT** delivers plain PolKA that decodes to 0 locally, for every routeID, without consulting Java. Such a dataplane cannot detect a stripped header. See open issue 1.

### 10. Ordering and stale state

Installation, per dataplane connection, follows the dependencies, and every step waits for its `potstate ok`:

1. `potport` on the ports, 2. `potkey`, 3. `potprof`, 4. `potroute`.

A headend route is exported as `potroute` only after its own `ok`; until then it follows section 4 (software path or drop), never `polroute`.

Withdrawal runs in the reverse order, and Java stops relying on an entry before it deletes it: the route leaves offload first (to the software path or a drop route), then `potroute` is deleted, then `potprof`, `potkey`, `potport`. An entry is considered gone only after its `ok`; without one, the dataplane connection is treated as unsafe for that profile and handled as a reconnection.

Changes:

- **Epoch change:** a single entry per (VRF, profile) is replaced atomically by `potprof` and `potkey` modifications with the new epoch. The dataplane must never accept two epochs for one profile, and never the old one after it acknowledged the new one. Packets still carrying the old epoch count as `stale-epoch`, as in Java; a rollover across several nodes therefore shows `stale-epoch` until every headend has switched, and should be done under monitor where that matters.
- **Failed installation:** a message is applied in full or not at all; after `fail` no part of it may be active.
- **Deletion, policy or path change:** treated as withdrawal followed by installation, in the orders above.

Control connection loss and dataplane restarts:

- **Java:** discards every state of the connection at once; every route that relied on it leaves offload (`reconnected`), and installation starts again after the new `capabilities` line.
- **Dataplane:** a dataplane must not keep PoT state active without its control connection. On losing the connection it removes every PoT entry (routes, verifiers, keys, ports) before, or instead of, continuing to forward; a dataplane that exits loses its state by construction. A backend whose forwarding state survives the controlling process (XDP programs stay attached after the user process exits; BMv2 and Tofino tables stay in the switch) must also make PoT entries expire when the control process stops refreshing them, so a crashed process cannot leave them active. How each backend does this is part of its own validation (open issue 2).

### 11. Required regression tests

Every implementation pull request keeps these permanent and green, for each backend it touches:

| Area | Required tests | Existing coverage |
| --- | --- | --- |
| traditional PolKA, PoT disabled | IPv4, IPv6, VLAN, bridge, tunnels, pseudowires, BGP VPNs | `mpls-polka01` to `12` (Java), `p4lang-rout180`, `181` (p4emu) |
| mPolKA | unchanged behaviour | `mpls-polka13` to `21`, `p4lang-rout182` to `185` |
| traditional and PoT tunnels at once | same network, same transit, same egress, distinct and shared paths | `mpls-polkapot08` (Java); to add per dataplane |
| dataplanes with and without PoT | a PoT path through a node or dataplane without PoT; capability absent, then present | `mpls-polkapot08`, `p4lang-polkapot01`; to add per dataplane |
| software fallback | headend, transit and egress on the software path, same verdicts as offload | `p4lang-polkapot01`; to add for transit and egress |
| acknowledgements | missing, failed and stale `potstate`, injected by a test dataplane | new in #14 |
| disconnection and reconnection | entries purged, resend, no offload before the new `ok` | new in #14 and per backend |
| capability withdrawal | reconnection with fewer tokens takes routes out of offload | new in #14 and per backend |
| epoch changes | atomic switch, no old epoch accepted after `ok`, `stale-epoch` in flight | new in #14 |
| stripped headers | `missing` under enforce and monitor, same routeID from another headend | `mpls-polkapot06`, `07`, `08`, golden vectors `plain-*`; to add per dataplane |
| conformance | golden and independent vectors | `test pot golden`, `test pot kat`, `potref.py check`; per backend runner |

A test that cannot run on a backend is reported as skipped with the reason, never as passed.

## Open issues

1. **Stripped headers at an egress without PoT support.** Section 9 cannot be enforced on a node whose dataplane delivers plain PolKA locally without PoT support: the dataplane decides, and Java never sees the packet. Keeping traditional PolKA offloaded there (section 8) and detecting stripped headers there (section 9) conflict. Proposed resolution, pending the maintainer: Java refuses to activate an enforce profile whose egress is such a node; the profile is reported as `egress-unenforceable`, PoT packets for it are dropped as for a disabled profile, and traditional PolKA keeps working unchanged. Detecting stripped headers then requires the egress to run a dataplane announcing `pot-verify`, or the Java dataplane.
2. **Stale state after a controlling process dies, per backend.** The shared engine exits with its process and is safe. XDP keeps its program and maps attached after `p4xdp_user` exits; BMv2 keeps its tables (`forwarder.py` does not stop on a closed connection); Tofino keeps its tables. Each of these needs an expiry mechanism (for example a heartbeat value refreshed by the control process and checked by the dataplane) before it may announce `pot-verify` or `pot-enforce`. Feasibility on Tofino and BMv2 is to be shown in their own issues (#17 and the BMv2 issue).

## Consequences

- One engine implementation serves every shell linked with `p4full` and its profiles; each shell is announced separately once validated.
- XDP, BMv2 and Tofino implement the same messages in their own handlers, checked against the same vectors.
- Adding PoT-PolKA or PathSec adds tokens, payload definitions and `init-mode` values, not new messages.
- `potstate` adds one line per installation, and Java keeps a small state per key and connection.
- Traditional PolKA, its messages and mPolKA are unchanged (section 8); the only interaction is the deliberate refusal of traditional PolKA on a route protected under enforce (section 9).
- `security-model.md` (fail-closed rule 2) and `potCapability.exportDecision` are updated in the first implementation pull request to match section 4.

## Alternatives considered

- A separate PoT control channel per dataplane: rejected, it duplicates the Common Message API and its connection, ordering and counter handling.
- Dataplanes computing expected values from the path: rejected, it needs IGP state in the dataplane, cannot be done in hardware, and would give one more implementation to keep identical to Java.
- One capability token for all shells of the engine: rejected, sharing code does not validate an I/O path or a buffer layout (the DPDK headroom question in #34 is an example).
- Inferring successful installation from the absence of errors: rejected, a silently ignored message would look installed.
- Drop routes in every case of missing offload: rejected in favour of decision A, because the software path gives the same verification and enforcement where the packet reaches Java.
