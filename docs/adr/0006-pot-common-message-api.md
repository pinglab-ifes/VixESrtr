# ADR-0006: Proof of transit in the Common Message API

- Status: proposed
- Date: 2026-12-20
- Issues: #14 (shared engine), #15 (DPDK), #16 (XDP), #17 (Tofino); review gate before any native code

## Context

freeRtr separates a distributed Java control plane from interchangeable dataplanes ("FreeRouter in a Nutshell", Figure 1). The Java process talks to every dataplane over one text protocol, the Common Message API (`servP4lang`/`servP4langConn` on the Java side):

- the dataplane opens with `platform`, `capabilities <tokens>`, `portname`, `cpuport`, the id ranges and `nomore`;
- Java then sends table updates as `<table>_<add|mod|del> <args>`;
- the dataplane reports counters as `<table>_cnt <args>`.

The same vocabulary is implemented by the shared C engine (`p4emu_tab.h`, `p4emu_fwd.h`, `p4emu_msg.h`, built into the `p4full`, `p4huge`, `p4dbg`, `p4nocr` and `p4tiny` profiles and linked with the `p4pcap`, `p4dpdk`, `p4raw`, `p4map`, `p4xsk`, `p4urng`, `p4udp`, `p4bench` and `p4min` shells), by XDP (`p4xdp_msg.h` and BPF maps), by BMv2 (`forwarder.py`) and by Tofino (`bf_forwarder.py`, `rare/`).

PolKA already uses it: `polkapoly` installs a port's CRC16 polynomial, `polkaidx` maps a decoded index to a next hop, and `polroute4/6` encapsulates at the headend (engine route command 9). The polynomial is also the CRC4EVER node identifier, so a CRC4EVER transit node needs no new routing state.

PoT must reach every dataplane without a parallel protocol, without assuming that every target has the same capabilities, for CRC4EVER, PoT-PolKA (Shamir) and PathSec alike, and without ever forwarding an unverified packet because a dataplane could not do what was configured.

## Decision

### 1. Messages (Java to dataplane)

All follow the existing `<table>_<add|mod|del>` convention. Algorithm-specific values travel as opaque hex fields that Java computes with `potAlgorithm`, so the dataplane does not need to resolve paths or know the IGP.

| Message | Arguments | Purpose |
| --- | --- | --- |
| `potport` | `<port> <alg>[,<alg>...]` | enable 0x88B5 on a port for the listed algorithms (`polka pot <algs>`); a port without it drops 0x88B5 |
| `potkey` | `<vrf> <profile> <epoch> <alg> <hex>` | per-profile secret material for transit nodes: unused by CRC4EVER, the share and LPC for Shamir, the node key for PathSec |
| `potprof` | `<vrf> <profile> <alg> <epoch> <policy> <routeid-hex> <verifier-hex>` | egress verifier; `verifier` is `potAlgorithm.egressExpected` (CRC4EVER: the expected proof); the routeID also marks the route as protected for the missing-header check |
| `potroute4`, `potroute6` | the `polroute4/6` arguments, then `<profile> <alg> <epoch> <init-mode> <init-hex>` | headend encapsulation, a new route command next to 9 and 10; `init-mode` `static` writes `init-hex` (CRC4EVER seed), `random` and `sequence` are reserved for Shamir and PathSec |

Secret material is never logged by either side and is masked in every show output; the p4lang channel is trusted (`security-model.md`).

### 2. Messages (dataplane to Java)

| Message | Arguments |
| --- | --- |
| `potport_cnt` | `<port> <transit> <ttl-expired> <malformed> <unsupported> <unknown-profile>` |
| `potprof_cnt` | `<vrf> <profile> <pass> <fail> <route-mismatch> <stale-epoch> <alg-mismatch> <missing> <disabled>` |
| `potstate` | `<table> <key> ok` or `<table> <key> fail <reason>`, once per installation attempt of `potport`, `potkey`, `potprof` or `potroute4/6` |

Java adds the dataplane counters to `show polka pot counters`, with the dataplane named.

### 3. Three separate states

Sharing the engine does not mean every backend is validated, and a validated backend may still fail to install a given profile. The three states are kept apart:

| State | Meaning | Where it is decided | What it allows |
| --- | --- | --- | --- |
| implementation validated | this backend passed the golden vectors and the PoT self-tests for this algorithm | at build time, recorded in the repository | announcing the algorithm's token |
| runtime ready | this dataplane instance announced `pot`, the algorithm token and, as needed, `pot-verify` and `pot-enforce` | at connection, from the `capabilities` line | sending `potport`, `potkey`, `potprof`, `potroute` |
| profile installed | the dataplane answered `potstate ... ok` for every message the profile needs | per profile, per dataplane | exporting routes that use the profile |

Validation per backend and per algorithm in the shared engine: the engine knows what it implements, and each I/O shell lists what it was validated for. A shell that does not declare anything validates nothing:

```c
// in p4emu_msg.h: algorithms the engine implements
static const char *potEngineAlgs = "crc4ever-crc32c crc4ever-crc32c-rb";
// in each shell, default "" through a weak definition in the engine
const char *potShellValidated = "crc4ever-crc32c crc4ever-crc32c-rb";
```

The engine announces `pot`, `pot-verify`, `pot-enforce` and `pot-<alg>` only for algorithms in both lists. A shell joins the list only in a pull request that adds its conformance and self-test results, so validating `p4pcap` does not validate `p4dpdk`. Engine profiles that lack something an algorithm needs (crypto for HMAC-based PathSec in `p4nocr` and `p4tiny`) leave it out of `potEngineAlgs` at compile time. XDP, BMv2 and Tofino keep their own lists in their own sources.

### 4. Export rule and fail-closed behaviour

`potCapability.exportDecision` (#30) decides, per route and dataplane, between export, the software path (the Java process encapsulates or verifies, as `p4lang-polkapot01` shows), and a drop route. It is extended with the installation state:

1. Never export a PoT route as `polroute4/6` or any plain PolKA command.
2. Export as `potroute` only when the dataplane is runtime ready for the algorithm and every needed `potstate` was `ok`.
3. Until then, or after a `fail`: under monitor, the software path; under enforce, see decision point A.
4. A `potprof` that failed to install leaves the routeID protected in Java's view: plain PolKA for that route that reaches Java is still counted as missing.
5. A dataplane that receives a message it cannot apply answers `potstate ... fail` and keeps forwarding exactly as before the message, which for a PoT route means it is not installed. It must never fall back to plain forwarding.
6. Removing a token or a `potstate fail` withdraws the export; the route returns to rule 3.
7. Every refusal is counted and logged with the dataplane, profile and reason, and is visible in `show polka pot capabilities`.

### 5. Validation evidence per backend

| Step | Shared engine | XDP | BMv2 | Tofino |
| --- | --- | --- | --- | --- |
| golden vectors | runner linked with `p4full`, like `p4bench` | same vectors through `BPF_PROG_TEST_RUN` | `simple_switch` with a Python runner | `tofino-model` with a PTF/bfrt runner |
| self-tests | `p4lang-polkapot*` per shell (`p4lang5.ini` for `p4udp` in CI, `p4pcap` and `p4dpdk` on the test VM) | `p4lang4.ini` profile | `p4lang1.ini` | hardware profile |
| announce | per shell, per algorithm | per algorithm | per algorithm | per algorithm and per compiled node |

## Decision points for the maintainer

- **A. Enforce without an installed profile.** The security model (fail-closed rule 2) and `exportDecision` currently export a drop route. The slice 3 guard instead keeps the tunnel on the software path, which is verified but not offloaded, and `p4lang-polkapot01` passes with it. Recommendation: the software path where the Java process is on the packet's path (headend tunnels, egress delivery), a drop route where punting would be required at line rate (transit on a dataplane that cannot update the proof). Both options are fail-closed; the choice affects availability and the punt load.
- **B. `potstate` acknowledgements** are new: no existing table is acknowledged per message. They are needed to tell "runtime ready" from "profile installed". The alternative, inferring success from the absence of errors, cannot detect a silently ignored message.
- **C. Message version.** Recommendation: announce `pot-v1` with the framework token, so a later change of argument layout is negotiated rather than guessed.

## Consequences

- One engine implementation serves every shell linked with `p4full` and its profiles; each shell is announced separately once validated.
- XDP, BMv2 and Tofino implement the same messages in their own handlers, checked against the same vectors.
- Java never needs to know which algorithm a dataplane can do beyond its tokens; adding Shamir or PathSec adds tokens, `potkey` content and `init-mode` values, not new messages.
- The `potstate` reply adds a little traffic per installation.

## Alternatives considered

- A separate PoT control channel per dataplane: rejected, it duplicates the Common Message API and its connection, ordering and counter handling.
- Dataplanes compute expected values from the path: rejected, it needs IGP state in the dataplane, cannot be done in hardware, and would give one more implementation to keep identical to Java.
- One capability token for all shells of the engine: rejected, sharing code does not validate an I/O path or a buffer layout (the DPDK headroom question in #34 is an example).
