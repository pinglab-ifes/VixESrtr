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

**Decision needed.** Which profile carries PoT on Tofino. Options:
1. **A PolKA-only PoT profile for both targets.** It fits Tofino 1 and Tofino 2, but has no MPLS: PoT over an MPLS inner packet, and label steering (ADR-0008) on Tofino, would not be available.
2. **The full PolKA profile with PoT, on Tofino 2 only.** It uses all 20 stages, so any later feature needs a stage given back.
3. **Both:** option 1 for Tofino 1, and PolKA with MPLS and mPolKA plus PoT (18 of 20) for Tofino 2. This keeps 2 stages free and allows mPolKA to be tested next to PoT, which BMv2 could not do.

Nothing is reduced or dropped until this is decided.
