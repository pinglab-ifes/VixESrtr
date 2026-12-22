# CRC4EVER on BMv2: evidence

Issue #61 (M3). Plan: [crc4ever-bmv2-tofino-proposal.md](../../crc4ever-bmv2-tofino-proposal.md), stages B1 to B4. This directory grows with each stage.

## B1: CRC-32C on BMv2 `crc32_custom`

**Question.** Can BMv2 compute both CRC4EVER hashes with the parameters CRC4EVER uses? Those are CRC-32C (polynomial 0x1EDC6F41, initial value and final XOR 0xFFFFFFFF, reflected input and output), the hop `CRC32C(nodeID ‖ out ‖ proof)`, and the 0x02 seed `CRC32C(profile ‖ routeID)`.

**How.**
- `misc/p4bmv2/test/polka/pot_hash.p4` makes two `hash()` calls, each its own BMv2 calculation: the hop, which `router.p4` computes, and the 0x02 seed. Java computes the seed and sends it in `potroute` (ADR-0006 section 6), so the dataplane never needs it; the probe checks it as a second test of BMv2's CRC-32C over a longer input.
- `run_pot_vectors.py` programs both calculations with `set_crc32_parameters`, sends the vectors through `simple_switch` from pcap files, and reads the results back.

Expected values come from two sources that share no code:
- the **Java golden vectors** (`misc/forward/pot_vectors_crc4ever.txt`, #13): every PoT transit hop (14) and every 0x02 headend seed (3);
- **`misc/pot/potref.py`**: 60 hop and 40 seed inputs, random with a fixed seed, plus edge values (0, 1, 0x7FFF…, 0x8000…, all ones).

Every golden expectation is also recomputed with potref; a disagreement counts as a failure.

**Controls**, each in its own switch run. Every vector must come out different:

| Control | Parameters |
| --- | --- |
| unprogrammed | BMv2 defaults |
| ieee | CRC-32 IEEE, init 0, no reflection: the hash of the original CRC4EVER prototype (nerds-ufes/CRC4EVER 36955cee) |
| no-init | CRC-32C without initial value and final XOR |
| no-reflect | CRC-32C without reflection |
| hop-only | only the hop calculation programmed, seed vectors checked |

**Result.** Two runs on the test VM on 2026-12-22, identical: 117 vectors, 0 mismatches, every control ok. Files:
- `b1/b1-run1.txt` and `b1/b1-run2.txt`: the runner output;
- `b1/b1-env.txt`: image digests, p4c version, and the SHA-256 of every source and of the compiled program.

The same check runs in CI, as a step of the `BMv2 P4 compile` job.

**What this establishes.**
- BMv2 `crc32_custom` computes CRC4EVER's CRC-32C exactly, for the hop and for the seed input. Reflection and the initial and final values are parameters of the calculation.
- **Every calculation must be programmed by the control plane.** Each `hash()` call is a separate calculation. If one is left unprogrammed, it silently computes a different CRC (the CRC-32 default) and packets still flow. The forwarder therefore has to program and confirm the CRC-32C calculation of `router.p4` (and the PolKA `crc16_custom`) before it installs any PoT entry (fail closed; B2).
- The prototype's hash (CRC-32 IEEE over the proof only) gives different values, which confirms that it is not wire-compatible with our format.

Note: the comment at the top of `pot_hash.p4` was corrected after these runs (the seed is computed by Java, not by `router.p4`). The code is unchanged, so the file's hash differs from the one in `b1-env.txt`.

## B2: CRC4EVER in `router.p4` and `forwarder.py`

**What was built.** The implementation is described in `misc/p4bmv2/test/polka/README.md`.
- 0x88B5 parsing.
- Transit with the CRC-32C hop.
- Egress verification under enforce and monitor.
- The missing-header check on protected routeIDs.
- The `potroute4/6` headend.
- PoT counters.
- Strict message validation with one `potstate` per message.
- The lease that disables every PoT path when the controller is gone.

It is opt-in with `forwarder.py --polka --pot`. Wire format, algorithm IDs and messages are unchanged (ADR-0001, ADR-0006).

**How it was tested.** `misc/p4bmv2/test/polka/test_pot.py`, run by `run_pot.sh` in a privileged container. It runs the real `simple_switch_grpc` and the real `forwarder.py`, with veth ports 1, 2 and 64 (CPU). A scripted control plane sends Java's messages, and scapy sends and captures frames.

| Section | Checks | What |
| --- | --- | --- |
| A startup | 4 | tokens announced are exactly `POT_VALIDATED`; CRC-32C programmed and confirmed over Thrift; lease written and renewed; no PoT entry before any message |
| B messages | 27 | 23 malformed messages refused with the reason of ADR-0006 section 6 (`bad-op`, leading zeros, `bad-port`, `bad-alg`, `bad-count`, `bad-vrf`, `bad-profile`, `unsupported-alg`, `bad-epoch`, `bad-policy`, `bad-routeid`, `bad-payload`, `bad-prefix`, `bad-nexthop`, `bad-mode`); nothing installed after them; a refused `potroute` leaves its prefix punted to the CPU, not routed; a valid `potport` accepted, also as a change |
| C golden vectors | 62 | every vector of `misc/forward/pot_vectors_crc4ever.txt` for both algorithms. 4 headend (IPv4 and IPv6 inner; the 2 with an MPLS inner are skipped, as in the engine runner). 14 transit, with the forwarded bytes identical to Java's. The egress verdicts pass, fail, route-mismatch, stale-epoch and alg-mismatch under enforce and monitor. Also unknown-profile (and unresolved or off profiles, which Java never installs), the 8 malformed and 3 unsupported cases, TTL expiry, missing under enforce and monitor, and plain PolKA. The verdict is read from the frames and the reason from the dataplane's own counters |
| D compatibility | 6 | epoch change: after the `ok` for epoch 1, an epoch-0 packet counts `stale-epoch` and is dropped, an epoch-1 packet is delivered, one profile entry; plain PolKA transit and PoT transit side by side, bytes as in Java |
| E stale state | 24 | ADR-0006 section 12.3, in the table below |
| F CRC failure | 6 | programming not confirmed (no switch on the Thrift port): no token, `potport` and `potroute` refused `not-ready`, the prefix punted, nothing installed, PoT never forwarded |

Stale state (section E). Each scenario checks that PoT transit is dropped, that `potroute` traffic is dropped and never sent as plain PolKA, and, where it applies, that plain PolKA keeps working:

| Scenario | Result |
| --- | --- |
| forwarder silent (SIGSTOP), connection open | after 4 s PoT is dropped while the entries are still in the tables (the lease alone disables them); plain PolKA forwarded; after SIGCONT the lease is renewed and PoT works again |
| kill -9 of the forwarder | the controller sees the connection close; after 4 s PoT is dropped; plain PolKA forwarded |
| new forwarder after the kill | no PoT entry left (the pipeline load resets the switch and the forwarder clears the PoT tables); PoT frames are punted, not forwarded, until `potport` is reinstalled |
| control connection closed | the forwarder expires the lease at once, removes every PoT entry and exits; PoT dropped at once |
| switch killed and restarted | the forwarder notices within 0.4 s and closes the connection; the new switch has no program, lease or entry until the new forwarder installs them; then PoT works |
| CRC programming failure | section F |

**Result.** Two runs on the test VM on 2026-12-22 with the final code: 129 checks, 0 failed, each. The legacy tests passed with the same `router.json`: `test_forwarding.py` (PolKA without PoT, 20 checks) and `test_failclosed.py` (13 checks). Files:
- `b2/run1/` and `b2/run2/`: the test output, the forwarder and switch logs, and the P4Runtime requests;
- `b2/legacy/`: the two legacy tests;
- `b2/env.txt`: image digests, the p4c version, and the SHA-256 of the compiled program, the vectors and every source;
- `b2/SHA256SUMS`.

CI runs the same three tests in the `BMv2 P4 compile` job.

**Tokens.** With `--pot`, the forwarder now announces `pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb`. This is allowed because the golden vectors, the functional tests and the stale-state tests of ADR-0006 sections 11 and 12.3 pass (ADR-0006 section 3). Without `--pot`, nothing is announced.

## Limitations of CRC4EVER on BMv2

- **Not yet a fully validated backend.** End-to-end runs with freeRtr (B3) and heterogeneous chains (B4) are pending. `--pot` is experimental and off by default.
- **Functional, not performance.** BMv2 is a software model: no rate, latency or resource figures come from it.
- **Lease grace.** After the forwarder dies or stops, PoT stays active for up to 3 s (the lease), then fails closed. A forwarder paused for longer loses PoT until it resumes: availability is traded for safety.
- **Thrift is required.** The CRC-32C parameters, the lease and the switch clock go over the BMv2 Thrift port, not P4Runtime, which has no call for them. The Thrift port must be reachable only locally (it has no authentication); `forwarder.py` uses 127.0.0.1.
- **No read-back of the CRC parameters.** BMv2 cannot report them. The confirmation is the Thrift call returning without an exception. The B1 vectors and section C show that the programmed calculation computes CRC-32C.
- **One node polynomial per switch.** BMv2 holds one `crc16_custom` polynomial, as for PolKA (#22). The CRC4EVER node identifier is that polynomial.
- **No mPolKA on BMv2.** `router.p4` has no mPolKA, so mPolKA compatibility cannot be shown on this backend. PoT never applies to mPolKA (ADR-0004).
- **Counter slots.** At most 256 PoT ports and 512 profiles or protected routes per forwarder session. Slots are not reused within a session, so counts never move from a removed entry to a new one. Past the limit, the message is refused (`fail dataplane`). Counters are reported every 2 s.
- **No /0 prefix.** The forwarder cannot install an LPM entry of length 0 over P4Runtime. This is an existing limitation, also for `myaddr`. A `potroute` for /0 would be refused, and its fallback punt would fail too.
- **Headend with an MPLS inner packet** is not covered by the vector runner (2 vectors skipped), as in the engine runner.

**Not established yet.** End-to-end operation with Java (B3: `p4lang-polkapot*` in Containerlab, counters in `show polka pot counters`) and BMv2 in a heterogeneous chain (B4).
