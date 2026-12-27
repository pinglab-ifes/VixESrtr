# CRC4EVER on Tofino: evidence

Issue #17 (M3). Plan: [crc4ever-bmv2-tofino-proposal.md](../../crc4ever-bmv2-tofino-proposal.md), stage T. Implemented in the same way as BMv2 ([../bmv2/README.md](../bmv2/README.md)). This directory grows with each step.

The Tofino toolchain is open-p4studio: bf-p4c 9.13.4 and `tofino-model`, in the image `fihle/open-p4studio` on the test VM. **No Tofino ASIC is available.** The model gives functional results only. Rates, latency and power on hardware are not measured here (T3).

## T1: the program compiles, and what it costs

**What was built** (`misc/p4bf`, behind the compile flag `HAVE_POLKA_POT`). It is the BMv2 design of #61, ported to TNA and T2NA, with the same wire format, checks, reasons and counters (ADR-0001, ADR-0006):
- 0x88B5 parsing;
- transit with the CRC-32C hop;
- egress verification under enforce and monitor;
- the missing-header check on protected routeIDs;
- the `potroute4/6` headend;
- the controller lease.

Without the flag, every profile compiles to the same program as before.

**Changes forced by the target, with the same behaviour:**
- **The hop CRC is fixed.** `CRCPolynomial<bit<32>>` with CRC-32C (0x1EDC6F41, reflected, init and final XOR 0xFFFFFFFF). Nothing is programmed at runtime. The controller will still read the configuration back over BfRuntime and confirm it before announcing anything (T2). BMv2 could not do that.
- **The routeID of a profile is matched, not compared.** A 128-bit comparison does not build as a gateway, so `tbl_pot_route` (vrf, profile, routeID) holds one entry per installed profile, and a miss means route-mismatch.
- **Header checks and the egress verdict are constant ternary tables.** The order of their entries is the order of checks of the Java reference and the shared engine, and the first match wins.
  - Header checks: malformed, unsupported algorithm, malformed length or profile 0, algorithm not enabled on the port, TTL.
  - Egress verdict: algorithm, epoch, route, proof, then enforce or monitor.
- **Lookups run in parallel.** Every table keyed on the headers is looked up at once, and only the decisions follow `tbl_polka`. On Tofino 1, a first version that chained the checks one after the other needed 5 more stages than PolKA alone; this one needs 2. Tofino 2 places the same program differently (10 to 17 stages of 20), still within its budget.
- **Counters** are indexed by an identity hash of {slot, reason}. A computed index is refused.
- **Lease.** The ASIC keeps its tables when the control process dies, as BMv2 does, but here the controller cannot read the switch clock.
  - The controller writes a new nonzero sequence number every second (0 closes PoT).
  - The first packet after a change sets deadline = now + 3 s, in the global timestamp in units of 65.536 µs.
  - PoT is live while 0 < deadline − now < 2^16 units (4.3 s). The upper bound keeps a deadline that wrapped from looking current: the 48-bit timestamp wraps every 78 h. The only exception is one 4.3 s window per wrap, after a controller has been gone for that long.
  - The bound is 2^16 rather than exactly 3 s because the 32-bit range comparison hits an internal error in bf-p4c.

**How it was measured.** Each profile, with and without PoT, was compiled for Tofino 1 (12 MAU stages) and Tofino 2 (20). The original tree (integration/pot d6609e98e6) gave the baseline. 22 compiles, with `misc/pot/tofino_resources.py` summarising each. Files: `t1/resources.md` (every column), `t1/env.txt`, `t1/compiles/<name>/` (compile log and `metrics.json`). `t1.tar.xz` also has `mau.resources.log`, the table summaries and the PHV allocation of each compile.

**Results.** Test VM, 2026-12-23, commit `2f6463f88c` (the tree compiled was checked file by file against it):

| Profile (flags) | Tofino 1: ingress stages, without → with PoT | Tofino 2: ingress stages, without → with PoT |
| --- | --- | --- |
| PolKA only (`POLKA`) | 10 → **12 of 12, fits** | 10 → 17 of 20, fits |
| PolKA, MPLS | 9 → 14, **does not fit** | 14 → 19 of 20, fits |
| PolKA, mPolKA | 11 → 13, **does not fit** | 10 → 18 of 20, fits |
| PolKA, MPLS, mPolKA | 11 → 15, **does not fit** | 14 → 18 of 20, fits |
| the PolKA profile of `c-polka.sh` (MPLS, POLKA, MPOLKA, NSH, LOCONN) | 12 → 17, **does not fit** | 16 → **20 of 20**, fits with no stage left |

Other costs of PoT, in the PolKA-only profile on Tofino 1:
- SRAM: 114 → 166 blocks;
- TCAM: 25 → 31 blocks;
- logical tables: 48 → 81;
- stateful (meter) ALUs: 1 → 3 (the lease);
- exact crossbar: 171 → 263 bytes;
- ingress latency: 230 → 264 cycles.

The full table is in `t1/resources.md`.

**What this establishes.**
- **Feasibility:** CRC4EVER with headend, transit and egress, both algorithms and the lease compiles for Tofino 1 and Tofino 2.
- **The binding constraint is stages, not memory.** On Tofino 1 only the PolKA-only profile fits, using every stage. On Tofino 2 every profile fits, but the full PolKA profile uses all 20 stages.
- **Without PoT nothing changes.** Built from the new tree without the flag, the program equals the original for both targets: same resources, and the same assembly once the names generated from source line numbers are set aside.

**Not established yet.** Nothing has run: the controller modules, the golden vectors on `tofino-model`, and the message, counter and stale-state tests are T2. Interoperability with the other dataplanes comes after T2. Hardware (T3) is not available.

**Decision (maintainer, 2026-12-23).** Both generations are supported, and PoT stays an explicit compile option. The standard profiles without PoT keep every feature they have.

| Script | Target | Flags | Ingress stages |
| --- | --- | --- | --- |
| `c-polka-pot.sh` | Tofino 1 (also builds for Tofino 2) | `HAVE_POLKA HAVE_POLKA_POT` | 12 of 12, no stage left |
| `c-polka-pot-t2.sh` | Tofino 2 | `HAVE_MPLS HAVE_POLKA HAVE_MPOLKA HAVE_POLKA_POT` | 18 of 20, 2 left |
| `c-polka-pot-t2full.sh` | Tofino 2, **experimental** | the whole `c-polka.sh` profile plus `HAVE_POLKA_POT` | 20 of 20: no headroom, any later feature needs a stage given back |

mPolKA next to CRC4EVER in `c-polka-pot-t2.sh` is coexistence only: PoT never applies to mPolKA frames (ADR-0004), and **there is no multicast proof of transit**.

**Per-stage allocation and memory** of the chosen profiles and their baselines, as `mau.resources.log` reports them (exact and ternary crossbar, hash bits, hash distribution units, gateways, SRAM, map RAM, TCAM, VLIW instructions, meter and stats ALUs, buses, per MAU stage): `t1/stages/`.
- `potmin-tofino.txt` (`c-polka-pot.sh`) against `base-polka-tofino.txt`;
- `pot-mpls-mpolka-tofino2.txt` (`c-polka-pot-t2.sh`) against `base-polka-mpls-mpolka-tofino2.txt`;
- `pot-tofino2.txt` (the experimental profile) against `base-full-tofino2.txt`.

The PHV allocation, table placement and dependency summaries of every compile are in `t1.tar.xz`.

**Pipeline limitations recorded.**
- **Tofino 1 has no stage left** in the PoT profile, and no MPLS. With MPLS (13 to 15 stages) or the full profile (17), PoT does not fit Tofino 1.
- **No MPLS inner packet on Tofino 1 with PoT.** A PoT frame whose inner packet is MPLS is verified and counted at the egress, then dropped, because the profile cannot route it. T2 tests this behaviour explicitly.
- **The lease bound** checked by the gateway is 4.3 s instead of exactly 3 s (a bf-p4c internal error, above). The deadline itself is 3 s after the clock anchors it (T2 below).
- **The lease clock reserves the packet generator of every pipe** (T2 below): one timer application, and its port. On Tofino 1 that port is 68 of each pipe, which is also the recirculation port of pipe 0. Generator packets and recirculated packets are told apart by their first byte. The PoT profiles do not recirculate, and recirculation next to the clock has not been exercised.
- **The hop hash must be programmed at runtime** (T2 below), although the P4 names CRC-32C.

## T2: controller and tofino-model (functional validation, in progress)

**Built.**
- **Controller:** `rare/api/pot.py`, wired into `bf_forwarder`. It ports the BMv2 controller logic to BfRuntime: validation and `potstate`, potport, potprof and potroute with rollback and the punt fallback, counters, the sequence lease, the idle timeout of #66, and shutdown before the forwarder exits.
- **Tests:** `tools/tofino-model-test/run_pot.sh` and `test_pot_tofino.py`, the Tofino twin of the BMv2 test. They run on `tofino-model` with the real `bf_switchd` and `bf_forwarder.py`, and recompute every expectation with `potref.py`.

**Findings** (development runs on the Tofino 1 profile, then the evidence runs below):
- **The hop hash.** The driver reports the compiled Hash as "pre_defined CRC_32" plus a seed, without its polynomial. Programming it as `user_defined` with init and final XOR 0xFFFFFFFF and seed 0 gives CRC-32C with init 0 and no final XOR: the model does not apply those two fields, and folds them into the seed. The controller now programs a pure CRC-32C with seed 0xe3ddf06b, which equals init and final XOR 0xFFFFFFFF for an 80-bit input (checked against `potref` on 20,000 random inputs). It then confirms every field on read-back, and refuses PoT otherwise. Every transit vector then matches Java's bytes.
- **The lease, as built in T1, was weaker than BMv2's.** The deadline was anchored by the first packet after a sequence change. If no packet passed between the last refresh and the controller's death, the next packet, whenever it arrived, still got 3 s of PoT. The test showed it: PoT transit was forwarded 5 s after the forwarder was stopped or killed.
- **Fixed with a lease clock** (approved by the maintainer, 2026-12-23; commit 21957cd7f6). A periodic timer application of the packet generator of every pipe sends a packet every 100 ms. Only these packets anchor the deadline; data packets only read it. The lease therefore runs out at most 3 s plus one clock period after the controller's last write, with or without traffic. Without the clock nothing is anchored and PoT stays closed. Details:
  - the parser recognises a clock packet by its port (pipe-local 68 on Tofino 1, 6 on Tofino 2) and the application id in its first byte; a recirculated packet starts with a zero cpu header;
  - the clock packet is dropped, in its own action on Tofino 1 and with an `exit` on Tofino 2, whichever costs no stage on that target; `vlan_in` does not count it;
  - stages are unchanged: 12 of 12 (Tofino 1), 18 of 20 and 20 of 20 (Tofino 2);
  - the controller programs the generator and reads it back. The source port must be set: it defaults to 0, a front panel port, and with it the model delivered the clock packets on port 0 of each pipe. The controller declares PoT ready only once every pipe has anchored its number; then it checks the clock every 5 s and reports a stop.
- **Frames shorter than an Ethernet frame.** A frame cut inside the PoT headers is shorter than 60 bytes. The model pads it with zeros, as a MAC does, so the PoT headers parse in full and the headers after them end past the frame. The Tofino parser then drops it (`PartialHdr`, seen in the model log) before any table. The verdict is the reference's (drop), but no counter sees it, so the reason (malformed) is not observable on Tofino. The test accepts this only when no counter moved.
- **The intermittent deliveries** (one route-mismatch under enforce, and other drops) were the kernel's own IPv6 multicast frames on the CPU port, punted by the switch behind the cpu header or sent on that veth directly. The test filtered multicast only on the first byte; it now filters both forms.

**Evidence runs** (`t2/`, code at 8111023eae, `tofino-model` with 4 pipes):

| Profile | Script | Checks | Failed | By section |
| --- | --- | --- | --- | --- |
| Tofino 1: PolKA + CRC4EVER | `c-polka-pot.sh` | 139 | 0 | A 4, B 22, C 64, D 5, E 15, F 3, G 7, H 6, R 13 |
| Tofino 2: PolKA + MPLS + mPolKA + CRC4EVER | `c-polka-pot-t2.sh` | 139 | 0 | A 4, B 22, C 64, D 5, E 15, F 3, G 7, H 6, R 13 |

An earlier pair of runs at e4e11a4ed6, without section R, gave 126 of 126 on both profiles.

What the checks cover, per section:
- **A:** golden vectors agree with `potref`; the hop hash is read back as CRC-32C; tokens are exactly `POT_VALIDATED` (none at 8111023eae; set at a28bf1f8cb, below); the lease clock anchors in every pipe.
- **B:** every malformed `potport`, `potprof` and `potroute` field is refused, and nothing is applied; a refused potroute leaves its prefix punted, never routed.
- **C:** 64 golden vectors of both algorithms (2 skipped: an MPLS inner packet at the headend is not routed by this runner). They cover headend IPv4 and IPv6, transit with Java's bytes, and every egress verdict under enforce and monitor (pass, fail, route-mismatch, stale-epoch, alg-mismatch, unknown-profile, malformed, unsupported, ttl-expired, missing). The reason is read from the switch counters. Path deviation with the routeID unchanged is dropped as fail under enforce, and delivered and counted under monitor. On Tofino 1, an MPLS inner packet is verified and counted, then dropped, because the profile has no MPLS; on Tofino 2 it is delivered.
- **D:** epoch change; legacy PolKA next to PoT.
- **H:** with the forwarder alive, stopping the clock closes PoT in the dataplane and the forwarder reports it; restarting it resumes PoT.
- **E:** a silent forwarder (SIGSTOP), kill -9, a new forwarder (nothing forwarded before its state is installed, everything after), connection closed. In every case potroute traffic is dropped, never sent plain, and plain PolKA still flows.
- **G:** idle timeout (#66). **F:** no PoT without a confirmed node polynomial.
- **R, switch restart:** `bf_switchd` is killed while the model, standing in for the ASIC, keeps forwarding with its tables. The forwarder exits at once (0.5 s). 5 s later PoT transit and potroute traffic are dropped, never sent plain, while plain PolKA is still forwarded from the tables: the lease closes PoT on a live dataplane, not on a dead switch. `bf_switchd` restarts (about 25 s) as a cold boot: the tables are empty, and nothing is forwarded until a controller installs them. A new forwarder confirms the hop hash and the lease clock in every pipe again; PoT is forwarded only after potport, and the headend encapsulates again after its potroute.
- **R on `tofino-model`, since #83:** `tofino-model` itself does not always survive section R. On the test VM it failed in 6 of 22 runs before this change, in several ways:
  - the model logs "Send failed" when `bf_switchd` is killed, then hangs or exits;
  - the model aborts on an assertion in `Mau::process_lookup` or on a corrupt heap (`malloc_consolidate`), once the restarted `bf_switchd` has connected;
  - the restarted `bf_switchd` hangs at `core_pll_ctrl0`, fails an assertion ("HW access fails"), or crashes.

  The test now searches the model and `bf_switchd` logs for these signs. What it cannot check is recorded as **NOT VERIFIABLE**, with what it found. That line is printed apart and never counted as passed.
  - **The model dies with `bf_switchd`:** R2 is not verifiable, because "PoT dropped" proves nothing without a dataplane. The model and `bf_switchd` are started again from cold, and R0 to R2 are tried once more.
  - **The restart of `bf_switchd` fails with one of these signs:** R3 is not verifiable. The model and `bf_switchd` are started again from cold, and R3 (nothing forwarded before a controller) and R4 (PoT back only from a new forwarder) are still required on that cold start.
  - **A restart that fails with none of these signs is still a FAIL.**

  The restart is given 120 s (it takes about 25 s), down from 600.

`t2/` holds the two test outputs, the forwarder, switchd (first start and restart) and model logs (`logs.tar.xz`), the three PoT compiles at this commit (flags, `metrics.json`, `mau.resources.log`), their per-stage tables (`stages/`), `resources.md`, `env.txt` and `SHA256SUMS`. The full Tofino 2 compile (`c-polka-pot-t2full.sh`) still fits, at 20 of 20 stages; it was compiled, not run.

**These are functional results of `tofino-model`.** They say what the program does, not how fast. Rates, latency, line rate and power need a Tofino ASIC (T3), which is not available.

**Not covered by T2:**
- a restart of the model itself (the ASIC losing its state with power): on `tofino-model` that is a new container, and a cold boot of `bf_switchd`, covered by R, leaves the same empty tables;
- heterogeneous interoperability: see TC-HET below;
- tokens: `POT_VALIDATED` was empty at that commit, so the forwarder announced no PoT capability (ADR-0006 section 3); set later, see Tokens below.

## TC-HET: Tofino with the other dataplanes

**What was added** (commit 9c977e9a1b). Tofino is the seventh dataplane in the TC-HET chain ([../tc-het/README.md](../tc-het/README.md)), in tests `p4lang-polkahet26` to `31`:

    r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (tofino) - r9 (bmv2) - r10 (java)

- **The chain** is that of `polkahet20` to `25`, with Tofino at node 4 in place of BMv2 and BMv2 at node 5 in place of XDP. The two P4 targets are neighbours, and with no XSK or XDP the tests need no root. Tofino takes every role: transit (26, 28, 29), headend (27), egress (30), and the negatives at its egress (31).
- **The Tofino 2 profile** (`c-polka-pot-t2.sh`), not the Tofino 1 one. The chain's IGP labels its traffic (segment routing). In a first run with the Tofino 1 profile, which has no MPLS, the labelled pings to node 4's own loopback arrived as MPLS and were dropped.
- **The `tof2v` shell** of `misc/pot/p4veth.sh` runs `tofino-model`, `bf_switchd` and this checkout's `bf_forwarder.py` in a privileged open-p4studio container that enters the tester's network namespace, as `bmv2v` does (`tools/tofino-model-test/tofv_inside.sh`). `build_tofv.sh` compiles the program once. The model reserves ports 1, 2 and 6, so the controller of node 4 exports ports 8 and 9 (`EXPORT_PORTS` in `genhet.py`), and the CPU port is 2.
- **Tokens, in the test only, at 9c977e9a1b.** The forwarder copy of each start announced the PoT tokens, as BMv2's does, so that Java handed PoT to the dataplane; `rare/api/pot.py` itself still had `POT_VALIDATED` empty. Since a28bf1f8cb the copy is used as it is (Tokens, below).
- **`pothop.py`** takes the node of each shell from the plan of each test, since BMv2 sits at node 4 in 20 to 25 and at node 5 here. Re-checking the B4 captures gives the same result as before (25 tests, ok).

**Found on the way:**
- **`tofino-model` reads link state from `/sys/class/net/<if>`.** The container's `/sys` showed the namespace it was mounted in, not the tester's, so every port stayed down: "channel disabled in IPB" on input, "transmitting to port N which is down" on output. `tofv_inside.sh` mounts a sysfs of the tester's namespace first.
- **`bf_switchd` binds Thrift 9090 and has no option to move it.** BMv2 in the same namespace used 9090 too, and `bf_switchd` aborted. The `bmv2v` shell now takes its Thrift port from `P4VETH_BMV2_THRIFT` (default 9090); runs with Tofino use 9091.
- **The model needs about a minute to start**, so tests with Tofino wait 150 s before convergence.

**Result.** Two passes on the test VM, 2026-12-23, at 9c977e9a1b with no local change, without root (`het-pass.sh`). Environment:
- `tofino-model`, `bf_switchd` and bf-p4c 9.13.4 of the open-p4studio image;
- BMv2 image `vixesrtr/bmv2-polka-test`;
- DPDK 25.11.3, kernel 7.0.0-30, OpenJDK 25.0.5.

Image digests and program hashes are in `het/run<n>/env.txt`. Both passes give the same figures:

| Test | Roles (H > T > E) | Tester | Counter checks | Hop records | Measured traffic unprotected | PolKA/PoT punted | Sent by a controller (all injected) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| polkahet26 | java > pcap dpdk **tofino** bmv2 > java | pass | 118, 0 failed | 15 | 0 | 0 | 0 |
| polkahet27 | **tofino** > dpdk pcap > java | pass | 106, 0 failed | 15 | 0 | 0 | 0 |
| polkahet28 | pcap > dpdk **tofino** > bmv2 | pass | 124, 0 failed | 18 | 0 | 0 | 0 |
| polkahet29 | bmv2 > **tofino** dpdk > pcap | pass | 124, 0 failed | 18 | 0 | 0 | 0 |
| polkahet30 | java > pcap dpdk > **tofino** | pass | 118, 0 failed | 12 | 0 | 0 | 0 |
| polkahet31 | negatives, **tofino** egress | pass | 161, 0 failed | 23 | 0 | 0 | 8 |

**What this establishes:**
- **Interoperability.** Every PoT frame Tofino receives from p4dpdk or BMv2, and every frame it sends to them, carries the proof `potref.py` computes. Example, polkahet26, profile 2601: `00000000`, `e7d5e38f` (after pcap), `9944875d` (after dpdk), `4f441687` (after Tofino), `c9235539` (after BMv2). These are the values of the same positions in B4, where BMv2 and XDP held them.
- **Roles.** Tofino encapsulates (27), updates in both directions (26, 28, 29), and verifies (30, 31). In polkahet31 the frames built by `potref.py` and injected next to Tofino's egress get the predicted verdicts:

  | Profile | Frames from | genuine | corrupted | bypass | stripped |
  | --- | --- | --- | --- | --- | --- |
  | route A, enforce | dpdk | deliver, pass | drop, fail | drop, fail | drop, missing |
  | route B, monitor | BMv2 | deliver, pass | deliver, fail | deliver, fail | deliver, missing |

  The path deviation of route A's other profile is counted as route-mismatch.
- **No fallback.** In the measured phase no PolKA or PoT frame reached a controller, the only frames a controller sent were the injected ones, and no measured packet crossed a protected region without PoT.

**Files.** `het/run1/`, `het/run2/`: `env.txt`, `pot-expect.txt`, `pothop.txt`, `hops.csv`, `SHA256SUMS`. `het/run1.tar.xz`, `het/run2.tar.xz`: the complete passes, with every capture and the forwarder, switchd and model logs of Tofino and the logs of BMv2.

**CI** runs tests 26 to 31 in job `selftest-heterogeneous`, next to 01 to 25 (with XSK and XDP, as root). The job pulls the image, sets huge pages and compiles the program. Run 51351591262 at 9c977e9a1b: 31 tests ran and passed, the six with Tofino among them; pot counters 31 tests, 0 failed; hop by hop 31 tests, ok; 37 minutes.

**Limits of this result:**
- **Functional only.** `tofino-model` is a model: no rate, latency or resource figures come from it.
- **XDP and XSK are not neighbours of Tofino** in these tests. They need root, and the chain keeps them out so that the tests run without it. Tofino's frames are standard 0x88B5 frames, and the shared engines and BMv2 read them here, but no test has XDP or XSK read or write Tofino's frames directly.
- **The Tofino 1 profile is not in TC-HET**, because it has no MPLS. It is covered by T2 alone.
- **Algorithm 0x01 only**, as in all of TC-HET; 0x02 on Tofino is covered by T2.

## Tokens

**Decision (maintainer, 2026-12-23).** After T2 and TC-HET, the Tofino forwarder announces the same tokens as BMv2 (a28bf1f8cb):

    pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb

They apply to both profiles. As before, they are announced only when the hop hash reads back as CRC-32C and the lease clock anchors in every pipe; otherwise none are announced, and Java keeps proof of transit in software. The `tof2v` shell no longer rewrites them.

**Checked at a28bf1f8cb** (`tokens/`, with `SHA256SUMS`):

| Run | Result |
| --- | --- |
| `tofino-model`, Tofino 1 profile | 140 checks, 0 failed (A 5, B 22, C 64, D 5, E 15, F 3, G 7, H 6, R 13) |
| `tofino-model`, Tofino 2 profile | 140 checks, 0 failed |
| TC-HET, polkahet26 to 31, the real forwarder | 6 of 6; pot counters 0 failed; hop by hop 0 problems |
| CI run 51362561496 | 31 TC-HET tests ran and passed; pot counters 0 failed; hop by hop ok |

- **A2:** the tokens announced are exactly `POT_VALIDATED`, both algorithms, verify and enforce included.
- **Java accepted them:** in polkahet27, r6 has both potroutes installed in Tofino and none in software.

**What the tokens rest on.** These are functional results of `tofino-model`, within the limits above. No ASIC has run this code (T3).
