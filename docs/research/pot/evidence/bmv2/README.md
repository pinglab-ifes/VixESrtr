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

**Later correction (B3).** The B2 runs above sent every message without the trailing blank that Java puts before the newline. With Java's framing, `potport`, `potprof` and `potroute` were refused `bad-count`, so nothing was offloaded: Java kept the routes in software, and traffic stayed protected. B3 found it. The forwarder now strips the trailing blank, `test_pot.py` sends Java's framing and checks the variants (section B grew from 27 to 32 checks, 134 in all), and `test_forwarding.py` grew to 22 checks (duplicate adds after a reconnection). The B2 files are kept as they were; the B3 directory has the runs of the corrected code.

**Tokens.** With `--pot`, the forwarder now announces `pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb`. This is allowed because the golden vectors, the functional tests and the stale-state tests of ADR-0006 sections 11 and 12.3 pass (ADR-0006 section 3). Without `--pot`, nothing is announced.

## B3: freeRtr end to end on BMv2 (Containerlab)

**What was run.** The freeRtr `p4lang-polkapot*` and `p4lang-rout18*` tests, with BMv2 as the dataplane of r1. The full tester script runs as in `userTester.java`, Java runs unchanged, and every case gets a fresh lab. The harness is in `misc/p4bmv2/test/polka/e2e/` and described in `misc/p4bmv2/test/polka/README.md`. One VM pass is [`b3/pass.sh`](b3/pass.sh), 14 cases. A case is `test:variant:mode`:
- **variant** `crc32c` is the test as committed in `cfg/`. `rb` changes the algorithm to `crc4ever-crc32c-rb` (0x02) in the lab copy. `+t6` adds an IPv6 PoT tunnel through BMv2 as transit, which the committed tests do not have. The variants are made by `potvariant.py`, and `cfg/` is never changed.
- **mode** `pot` runs `forwarder.py --polka --pot`; `nopot` runs it without `--pot`. `res` adds the resilience phases (`resilience.py`); `obs` only observes them without `--pot`.

**Checks.** Every case passes only if all of them pass:
1. The tester script: every `tping` and `dping` result as expected, and the output block that writes the `.pot` file.
2. `pot-expect.py` on BMv2's own counters, as Java reads them back (`show polka pot counters`).
3. `pote2e.py` on captures of every BMv2 port, both directions, the CPU port included. Every PoT frame is decoded, and every proof and seed is recomputed with `misc/pot/potref.py`. The headend, transit and egress roles are each counted, with the inner IPv4 and IPv6 apart. In the measured phase no PolKA or PoT frame may cross the CPU port, so Java does no part of the work. Over the whole run, no packet to a protected destination may leave a data port without PoT.
4. In `res` cases, `resilience.py`. Three outages, each held for 15 s:
   - `agent-kill`: the forwarder is killed;
   - `ctl-clear`: Java closes the connection (`clear p4lang p4`);
   - `switch-kill`: `simple_switch_grpc` is killed and restarted.
   In each window the protected probes must get 0 %, and the captures must show 0 protected packets sent on. Afterwards every probe must be back at 100 % and stay there for 30 s, and the verifiers must count no `fail` or `missing`.
5. In `nopot` cases, every ping outcome must equal a baseline taken from the dataplane of before B2 (`outcomes.py`, `nopot-baseline/`).

**Result.** Two passes on the test VM on 2026-12-22, at commit `493525b0dc` with no local change. Each pass: 14 of 14 cases passed. The two passes have identical figures, except the recovery times.
- **Environment:** kernel 7.0.0-30, Docker 29.1.3, Containerlab 0.83.0; image digests and file hashes in `b3/run<n>/env.txt`.
- **Unit tests** on the same tree (`b3/unit/`): `test_pot.py` 134 checks, `test_forwarding.py` 22, `test_failclosed.py` 13, 0 failed.
- **CI:** the same cases ran in run 51174155229 on the same commit, all 15 jobs green:
  - job `bmv2-e2e`, sets `crc32c`, `rb` and `legacy`;
  - TC-HET, below.

| Case | BMv2 role, measured (inner IPv4/IPv6 frames) | PolKA/PoT on the CPU port | Counter checks | Outages: protected packets sent on | Recovery, first full pass (s) |
| --- | --- | --- | --- | --- | --- |
| polkapot01 crc32c | headend 20/20 | 0 | 29, 0 failed | 0, 0, 0 | 2.7 to 18.7 |
| polkapot01 rb | headend 20/20 | 0 | 29, 0 failed | 0, 0, 0 | 2.6 to 18.9 |
| polkapot02 crc32c | headend 20/10, transit 10/0, egress 35/20 | 0 | 64, 0 failed | 0, 0, 0 | 12.7 to 19.2 |
| polkapot02 crc32c+t6 | headend 20/20, transit 10/10, egress 35/30 | 0 | 72, 0 failed | (no `res`) | |
| polkapot02 rb+t6 | headend 20/20, transit 10/10, egress 35/30 | 0 | 72, 0 failed | 0, 0, 0 | 7.8 to 18.4 |
| polkapot03 crc32c, rb | none, by design: the route is refused and punted to Java | 60 (Java's software PoT) | 34, 0 failed | | |
| rout180, rout181 | legacy PolKA, no PoT | | script only | rout180: legacy probes kept working | 0.1 to 19.2 |

In every case, captures over the whole run show 0 packets to a protected destination leaving a data port without PoT.

**What this establishes.**
1. **Both algorithms.** `crc4ever-crc32c` and `crc4ever-crc32c-rb` work end to end with Java. The `rb` seed in every headend frame equals `potref.seed(profile, routeID)`.
2. **The three roles, IPv4 and IPv6.** BMv2 is headend (polkapot01, polkapot02), transit (polkapot02, with IPv6 transit only through `+t6`) and egress (polkapot02). Every proof matches `potref.py`. Each egress strips the header and never sends it on.
3. **Negatives.** In polkapot02, BMv2's egress counts 10 `missing` (profile 111) and 10 `route-mismatch` (profile 113) and drops them under enforce. The probes that expect a drop get 0 %.
4. **BMv2, not Java, does the work.** In the measured phase of every PoT case, no PolKA or PoT frame crosses the CPU port and Java's software PoT counters stay at 0. The one exception is polkapot03, which tests exactly that fallback: the route is refused, the prefix is punted to Java, and it is never left to a covering route. BMv2's own table hit counters are in `evidence.txt`.
5. **Legacy PolKA unaffected.** rout180 and rout181 pass with and without `--pot`. In every resilience window, the legacy probes keep working while PoT is closed.
6. **Resilience, fail closed.** No protected packet left BMv2 in any outage. The lease shuts PoT within 3 s of the forwarder's death. A closed controller connection makes the forwarder drop its entries and exit. When the switch is killed, the forwarder exits (B2 measured 0.4 s), and the restarted switch starts empty. After each outage Java reinstalls everything and the probes recover. The recovery time (2.6 to 19.2 s) is set by Java's reconnection and route convergence, not by BMv2.
7. **Without `--pot`, behaviour unchanged.** `b3/nopot-control/` compares the dataplane of before B2 (integration/pot `d68ead118a`, `router.json` sha256 `425853cf…`) with the branch at `0495cbe6f1`, both run without `--pot` in the same harness. In the 5 cases every ping outcome and every counter check failure is identical: rout180 142/0, rout181 142/0, polkapot01 152/0, polkapot03 148/0, polkapot02 104/50. In polkapot02 the failures are the same on both sides because BMv2 without `--pot` hands the protected traffic to Java, which drops it (r1 counts `missing`). The control is also the CI baseline: `nopot` cases fail if any outcome differs. One difference is intended: after a reconnection Java adds every entry again, and the legacy forwarder of before B2 crash-loops on the duplicate add (`control-test_forwarding.txt`: 2 of 23 checks fail). The branch updates the entry instead.

**Files.**
- `b3/run1/`, `b3/run2/`: per case, the tester script output, `pot-expect.txt`, `pote2e.txt`, `resilience.log`, `evidence.txt` (BMv2 tables, counters, lease), `events.log`, `marks.txt` and the `.pot` file. Also `env.txt`, `summary.txt` and `SHA256SUMS`.
- `b3/run1.tar.xz`, `b3/run2.tar.xz`: the complete passes, with every capture, log and lab configuration.
- `b3/unit/`: the three unit suites on the same tree.
- `b3/nopot-control/` and `nopot-control.tar.xz`: the comparison without `--pot`, at `0495cbe6f1` (the harness commit before the documentation changes; the dataplane files have not changed since, except `forwarder.py`'s Thrift connection in `52b8c5d436`, which also applies without `--pot`).

## B4: BMv2 in TC-HET

**What was added.** BMv2 is the sixth dataplane in the TC-HET chain ([../tc-het/README.md](../tc-het/README.md)).
- The `p4veth.sh` shell `bmv2v` runs `simple_switch_grpc` and `forwarder.py --polka --pot` in a container, inside the tester's network namespace.
- `cfg/p4lang-bmv2.ini` registers that shell.
- `misc/pot/genhet.py` generates `p4lang-polkahet20` to `25`. They take BMv2 in place of p4xsk; tests 01 to 19 are unchanged byte for byte.
- `pothop.py` knows the new node.

| Test | Roles (H > T > E) | Counter checks | Hop records |
| --- | --- | --- | --- |
| polkahet20 | java > pcap dpdk **bmv2** xdp > java | 118, 0 failed | 15 |
| polkahet21 | **bmv2** > dpdk pcap > java | 106, 0 failed | 15 |
| polkahet22 | pcap > dpdk **bmv2** > xdp | 124, 0 failed | 18 |
| polkahet23 | xdp > **bmv2** dpdk > pcap | 124, 0 failed | 18 |
| polkahet24 | java > pcap dpdk > **bmv2** | 118, 0 failed | 12 |
| polkahet25 | negatives, **bmv2** egress | 161, 0 failed | 23 |

**Result.** Two passes on the test VM on 2026-12-22, at commit `493525b0dc` with no local change, run by the maintainer with sudo (`tc-het/pass.sh`; p4xsk and p4xdp need root). Each pass: 30 of 30 tests (polkahet01 to 25 and the ADR-0008 Java tests mpls-polkapot11 to 15), pot counters 30 tests with 0 failed, hop by hop 25 tests with 0 problems, 12 expected bypasses reproduced (those of the ADR-0008 phase 1 tests). The figures of the two passes are identical except the counts of the `@pre` gate snapshot. The TC-HET passes overlapped in time with B3 pass 1 on the same VM. Both passed, so the load did not matter here, but the timings in either run are not those of an idle machine. CI: job `selftest-heterogeneous` in run 51174155229.

**What this establishes.**
- **Interoperability.** Every PoT frame BMv2 receives from p4pcap, p4dpdk or p4xdp, and every frame it sends to them, carries the proof `potref.py` computes. Example, polkahet20, profile 2001: `00000000`, `e7d5e38f` (after pcap), `9944875d` (after dpdk), `4f441687` (after BMv2), `c9235539` (after xdp).
- **Roles.** BMv2 is headend (21), transit (20, 22, 23) and egress (24, 25) in mixed chains. In polkahet25, the injected genuine, corrupted, bypass and stripped frames get at BMv2's egress the verdicts `potref.receive` predicts.
- **No fallback.** In the measured phase no PolKA or PoT frame reached a controller, and the only frames a controller sent were the injected ones.

**Files.** `b4/run1/`, `b4/run2/`: `env.txt`, `pot-expect.txt`, `pothop.txt`, `hops.csv`, `mplscheck.txt`, `SHA256SUMS`. `b4/run1.tar.xz`, `b4/run2.tar.xz`: the complete passes, with every capture and the BMv2 forwarder and switch logs. The earlier TC-HET passes in `../tc-het/` are left as they were.

## Idle timeout (#66, after B4)

**What changed.** With `--pot`, `forwarder.py` treats the control plane as lost when no line has arrived for `--pot-idle` seconds (default 100, at least 5): it expires the lease, removes every PoT entry, shuts the connection and exits. Any line counts, Java's `keepalive` included; Java sends one every 31 export rounds, about 31 s by default. The lease thread can no longer renew after the shutdown. Without `--pot` nothing changes.

**How it was tested.**
- `test_pot.py` section G, 19 checks:
  - a value below the minimum is refused;
  - keepalives, or any other line, every 2 s keep the session for more than twice the timeout;
  - a silent controller with the socket open: the forwarder closes the connection 6.6 s after the last line (timeout 6 s). The lease reads 0 at once and stays 0, every entry is removed, PoT transit and potroute traffic are dropped and never sent plain, and plain PolKA is still forwarded;
  - a new forwarder is reinstalled and works;
  - the default of 100 s applies without the option.
- `resilience.py` phase `partition`, in the Containerlab lab with Java unchanged and its default export interval:
  - the management link of BMv2 drops every packet both ways (`tc` matchall), so no connection is closed;
  - the forwarder must leave by itself within its default timeout and a few seconds;
  - the window then starts: protected probes must get 0 %, plain PolKA 100 %, and the captures must show no protected packet sent on;
  - the partition is lifted and recovery is measured as in the other phases.

**Result.** Commit `b9fcfcedaf` with no local change, test VM, 2026-12-23. Files in `idle/`: `unit/` and one directory per case, with `env.txt`, `summary.txt`, `SHA256SUMS`, and the complete run in `idle/e2e.tar.xz`.
- **Unit suites:** `test_pot.py` 153 checks (A 4, B 32, C 62, D 6, E 24, F 6, G 19), `test_forwarding.py` 22, `test_failclosed.py` 13, 0 failed.
- **End to end:** `polkapot01` crc32c, `polkapot02` rb+t6 and `rout180`, each with all four phases: 3 of 3 passed.
  - The forwarder left by itself 93.5, 71.9 and 95.1 s into the partition. Each time is the 100 s timeout minus the time since the last line it had received.
  - In the windows: protected probes 0 %, plain PolKA 100 %, and 0 protected packets sent on (10 and 25 packets given to BMv2).
  - After the partition was lifted, the first full pass came after 13.8 s (`polkapot01`), and recovery was confirmed by 30 s without a loss.
  - Each case has exactly 4 forwarder exits, one per phase. The idle timeout never fired during normal operation with Java's real keepalive cadence.

**Before and after the timeout** (`idle-v2/`, commit `a74d679872`, the same forwarder; the test also measures the part of the partition before the timeout).

The first runs (`idle/`) answer only for the period **after** the timeout. Their "0 protected packets sent on" covers the window that starts once the forwarder has left, plus the lease and 2 s. No probe ran before the timeout, so for that period only the whole-run invariant applied: no packet to a protected destination left without PoT. `resilience.py` now also probes 10 s into the partition, and `pote2e.py` counts that window (`active` in `marks.txt`).

| Period of the partition | PoT state in BMv2 | What the captures show (polkapot01 crc32c; polkapot02 rb+t6) |
| --- | --- | --- |
| before the timeout (up to 100 s) | **still active.** The controller's last state stays in force: this is the exposure the timeout bounds | protected probes 100 %. Every protected packet sent on carried its proof: 10 of 10, and 30 (the other 5 ended at BMv2, the egress, towards Java). **0 without PoT** |
| the timeout expires | the forwarder removes every PoT entry, expires the lease and exits (after 95.2, 85.3 and 94.0 s) | |
| after the timeout | **closed** | protected probes 0 %. **0 protected packets sent on**, of 10 and 25 given to BMv2. Plain PolKA 100 % |
| whole run, every phase | | 0 packets to a protected destination left a data port without PoT |

So the zero-leakage result holds in two different senses:
- **Before the timeout:** nothing left without proof of transit, but protected traffic still flowed on the state the controller had installed.
- **After the timeout:** nothing protected left at all.

The 3 cases passed again, with 4 forwarder exits each.

**What remains, and the default.**
- **Default kept:** `--pot-idle` stays configurable with a default of 100 s, so PoT can stay active for up to 100 s after a silent partition. During that time it acts on the last state the controller installed, which may no longer be what the controller wants.
- **Faster detection, a future improvement** (not implemented): `TCP_USER_TIMEOUT` on the control socket would detect a partition in seconds, because the forwarder writes counters every 2 s and a partition stops the acknowledgements. Another option is a shorter keepalive period from Java. Both are listed in #66.

## Limitations of CRC4EVER on BMv2

- **Functional, not performance.** BMv2 is a software model: no rate, latency or resource figures come from it. The times recorded here describe behaviour; they are not benchmarks. Examples are the recovery after an outage, the lease expiry and the idle exit. Some runs shared the VM with other experiments: B3 pass 1 with the TC-HET passes, the T1 compiles with the #66 runs.
- **`--pot` is opt-in.** Without it, BMv2 behaves as before B2 and announces no PoT capability.
- **Lease grace.** After the forwarder dies or stops, PoT stays active for up to 3 s (the lease), then fails closed. A forwarder paused for longer loses PoT until it resumes: availability is traded for safety.
- **A partition that keeps the TCP connection open leaves PoT active.** The forwarder renews its own lease while it runs, so it does not notice a controller that stops talking without closing the connection. Java's routes stay installed as they were. *Addressed after B3 by #66:* with `--pot`, no line from the controller for `--pot-idle` seconds (default 100) now closes PoT as a lost connection would. PoT can therefore stay active for up to that long after a silent partition. The evidence of B3 and B4 above was recorded before this change.
- **Convergence after a reconnection.** Java's route convergence removes and adds the potroutes again after a reconnection (`myaddr_del`, then the add). BMv2 follows Java's routes exactly. If a less specific route covered a protected prefix, traffic would follow it for that moment, as it would in Java's own software forwarding. The captures show no unprotected packet in any run, but that is a property of these topologies, not a guarantee.
- **Thrift is required.** The CRC-32C parameters, the lease and the switch clock go over the BMv2 Thrift port, not P4Runtime, which has no call for them. The Thrift port must be reachable only locally (it has no authentication); `forwarder.py` uses 127.0.0.1.
- **No read-back of the CRC parameters.** BMv2 cannot report them. The confirmation is the Thrift call returning without an exception. The B1 vectors and section C show that the programmed calculation computes CRC-32C.
- **One node polynomial per switch.** BMv2 holds one `crc16_custom` polynomial, as for PolKA (#22). The CRC4EVER node identifier is that polynomial.
- **No mPolKA on BMv2.** `router.p4` has no mPolKA, so mPolKA compatibility cannot be shown on this backend. PoT never applies to mPolKA (ADR-0004).
- **No ADR-0008 label steering on BMv2.** `router.p4` has no segment-routing steering into the PoT route. The ADR-0008 tests run in Java and on the C engines.
- **Coverage gaps.** IPv6 transit through BMv2 is covered only by the `+t6` variant, not by a committed `cfg/` test. TC-HET uses algorithm 0x01 only; 0x02 on BMv2 is covered by B2 and B3.
- **Counter slots.** At most 256 PoT ports and 512 profiles or protected routes per forwarder session. Slots are not reused within a session, so counts never move from a removed entry to a new one. Past the limit, the message is refused (`fail dataplane`). Counters are reported every 2 s.
- **No /0 prefix.** The forwarder cannot install an LPM entry of length 0 over P4Runtime. This is an existing limitation, also for `myaddr`. A `potroute` for /0 would be refused, and its fallback punt would fail too.
- **Headend with an MPLS inner packet** is not covered by the vector runner (2 vectors skipped), as in the engine runner.
- **Legacy forwarder behaviour kept.** Without `--pot`, the forwarder does not notice a switch restart. When the controller closes the connection it loops reading the closed socket: about 290,000 log lines in 5 s, in the control of before B2 and on the branch alike (`b3/nopot-control.tar.xz`, `rout180-nopot-obs/forwarder.log`). This is unchanged on purpose. With `--pot` the forwarder exits on a closed connection and watches the switch.

## Bugs found and fixed during B3 and B4

| Bug | Effect | Fix |
| --- | --- | --- |
| Java's trailing blank before the newline counted as an argument | every `potport`, `potprof` and `potroute` refused `bad-count`; Java kept the routes in software (still protected) | `forwarder.py` strips it; `test_pot.py` sends Java's framing |
| `potstate` echoed an empty key | a malformed answer for some refusals | empty fields answered as `-` |
| Duplicate add after a reconnection | the forwarder crashed and restarted in a loop (also before B2) | `switch.py` turns an INSERT that exists into a MODIFY, and back |
| Thrift name lookup with `AI_ADDRCONFIG` in a namespace with only loopback | CRC programming not confirmed, so no PoT announced (fail closed) | the lookup for 127.0.0.1 without `AI_ADDRCONFIG` |
| `p4veth.sh` restarted its dataplane after SIGTERM | a container outlived the test | the shell exits on a signal |

**Status.** With B1 to B4 done and recorded at `493525b0dc`, CRC4EVER on BMv2 is a validated backend within the limitations above.
