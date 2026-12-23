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
- **The lease bound** is 4.3 s instead of exactly 3 s (a bf-p4c internal error, above).
- **The hop hash must be programmed at runtime** (T2 below), although the P4 names CRC-32C.

## T2: controller and tofino-model (in progress)

**Built.**
- **Controller:** `rare/api/pot.py`, wired into `bf_forwarder`. It ports the BMv2 controller logic to BfRuntime: validation and `potstate`, potport, potprof and potroute with rollback and the punt fallback, counters, the sequence lease, the idle timeout of #66, and shutdown before the forwarder exits.
- **Tests:** `tools/tofino-model-test/run_pot.sh` and `test_pot_tofino.py`, the Tofino twin of the BMv2 test. They run on `tofino-model` with the real `bf_switchd` and `bf_forwarder.py`, and recompute every expectation with `potref.py`.

**Findings so far** (Tofino 1 profile; not yet evidence, the runs are development runs):
- **The hop hash.** The driver reports the compiled Hash as "pre_defined CRC_32" plus a seed, without its polynomial. Programming it as `user_defined` with init and final XOR 0xFFFFFFFF and seed 0 gives CRC-32C with init 0 and no final XOR: the model does not apply those two fields, and folds them into the seed. The controller now programs a pure CRC-32C with seed 0xe3ddf06b, which equals init and final XOR 0xFFFFFFFF for an 80-bit input (checked against `potref` on 20,000 random inputs). It then confirms every field on read-back, and refuses PoT otherwise. Every transit vector then matches Java's bytes.
- **The lease, as built in T1, is weaker than BMv2's.** The deadline is anchored by the first packet after a sequence change. If no packet passes between the last refresh and the controller's death, the next packet, whenever it arrives, still gets 3 s of PoT. The test shows it: PoT transit was forwarded 5 s after the forwarder was stopped or killed, then dropped. A fix is pending a decision (the packet generator, below).
- **Frames truncated inside the PoT headers** are dropped by the parser, before the malformed counter, and one case was delivered. This is under investigation.
- **One route-mismatch under enforce** was delivered once and dropped in other runs. This is under investigation.

Latest development run: 119 checks, 5 failed (the open points above). Everything else passes, including both algorithms, headend IPv4 and IPv6, every egress verdict, path deviation with the routeID unchanged under enforce and monitor, the epoch change, legacy PolKA, connection closed and the idle timeout.
