# Proposal: CRC4EVER on BMv2, then Tofino

- Status: **proposed** (2026-12-22). Nothing is implemented. Each stage below starts only with the maintainer's approval.
- Issues: #17 (Tofino, M3); a new issue for BMv2 if stage B is approved.
- Depends on: ADR-0001 (EtherType 0x88B5), ADR-0003 (CRC-32C), ADR-0006 (Common Message API), the golden vectors (#13). No new wire format, message or algorithm is proposed.

## Why

CRC4EVER runs on Java, p4udp, p4pcap, p4dpdk, p4xsk and p4xdp, validated alone and together (TC-HET). The two P4 targets of the platform have PolKA but no proof of transit:
- **BMv2:** PolKA (#25), validated in Containerlab, and the `BMv2 P4 compile` CI job.
- **Tofino:** PolKA and mPolKA in `master` (#48).

Without them, the M3 criterion "CRC4EVER on libpcap, DPDK, XDP, Tofino" stays open, and no hardware result exists.

The order is BMv2 first, then Tofino. BMv2 uses the same P4-16 language as Tofino and runs on the test VM and in CI, so the P4 design and the controller code can be checked there. BMv2 is a functional reference only, and its results are never used as performance evidence (`dataplanes/bmv2.md`). Tofino needs a toolchain and hardware that the project does not have in hand today.

## What both targets must do

The same as every other backend, as ADR-0006 defines it:

| Role | Work in the P4 program | Message (ADR-0006) |
| --- | --- | --- |
| headend | push the PolKA header and the 12-byte PoT header (common header plus 4-byte proof) with PoT₀ from the controller | `potroute4/6` |
| transit | decode the next index as PolKA does, then `proof = CRC-32C(nodeID ‖ index ‖ proof)` over 10 bytes, TTL −1; the header is otherwise unchanged | `potport` |
| egress | match (VRF, profile), check version, algorithm, epoch and routeID, compare the proof with the expected value, then strip 32 bytes or drop (enforce) or count and forward (monitor) | `potprof` |
| missing header | traditional PolKA (0x8842) whose routeID is protected by an active profile: refused under enforce, counted under monitor (ADR-0006 section 9) | `potprof` |
| counters | `potport_cnt` and `potprof_cnt`, read by the controller every second | dataplane to Java |
| acknowledgements | `potstate ... ok` or `fail <reason>` for every message, nothing installed on a failure | dataplane to Java |

**Algorithms:** 0x01 `crc4ever-crc32c` and 0x02 `crc4ever-crc32c-rb`. They differ only in PoT₀, which the controller computes.

**Fail-closed rules apply unchanged:**
- 0x88B5 is dropped on a port without `potport`;
- an unknown algorithm or a malformed header is dropped;
- a target announces `pot-v1` and its algorithm tokens only when the PoT program is loaded and ready.

## Stage B: BMv2

**Verified facts** (code read, not yet run for PoT):
- `misc/p4bmv2/include/ig_ctl_polka.p4` decodes PolKA with `hash(..., HashAlgorithm.crc16_custom, ...)`. `forwarder.py` programs the polynomial through `simple_switch_CLI set_crc16_parameters` and installs `tbl_polka` entries only after the programming is confirmed (#25).
- BMv2 has one polynomial per switch, and an unprogrammed custom CRC still returns values.
- The BMv2 tests (`misc/p4bmv2/test/polka/`) already have a golden-vector runner, a forwarding test through `router.p4`, a fail-closed test and a Containerlab end-to-end lab that runs without KVM.

**Design (proposed):**
- **Parser and headers:** `hdr_polka.p4` gets `polka_pot_t` (8 bytes) and `pot_crc_t` (4 bytes), and `cst_ethertype.p4` gets `ETHERTYPE_POLKA_POT`. The parser takes 0x88B5 only under `HAVE_POLKA_POT`; otherwise the packet takes the existing unknown-EtherType path.
- **Transit:** a second custom hash, `HashAlgorithm.crc32_custom`, over (nodeID 32 ‖ `polka_next` 16 ‖ proof 32).
  - **CRC parameters:** CRC-32C is programmed at start with `set_crc32_parameters`: polynomial 0x1EDC6F41, init and final XOR 0xFFFFFFFF, reflected.
  - **nodeID:** it is the programmed PolKA polynomial, kept as an action parameter of a one-entry table that `polkapoly` sets.
  - **Startup check:** `forwarder.py` checks CRC-32C with the check value 0xE3069283 before it announces anything. If it cannot confirm the parameters, it announces no PoT token.
- **Headend:** a new `tbl_potroute4/6` next to the `polroute` tables. Its action takes routeID, profile, algorithm, epoch and PoT₀, and emits both headers.
- **Egress:** `tbl_potprof` (key VRF, profile), with action parameters for routeID, epoch, algorithm, policy and expected proof.
  - **Reasons:** each reason is an indirect counter index.
  - **Order:** verification happens before decapsulation.
  - **Missing header:** this check is `tbl_potprot` (key VRF, routeID) on the 0x8842 egress path.
- **Controller:** `forwarder.py` parses `potport`, `potprof` and `potroute4/6` strictly, as `p4emu_msg.h` does, and answers `potstate`. It reads the counters every second. The capabilities line gets `pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb`.

**Unverified, checked first in B1:**
- whether `simple_switch_CLI` accepts `set_crc32_parameters` with reflection on this BMv2 version;
- whether a `crc32_custom` calculation coexists with the PolKA `crc16_custom` one, each with its own parameters;
- the `max` argument that keeps all 32 bits of the v1model `hash()` result.

**Steps, each its own pull request:**

| Step | Delivers | Acceptance |
| --- | --- | --- |
| B1 | probe program `pot_hash.p4` and runner, as `polka_hash.p4` | every CRC4EVER golden vector (#13) and `potref.py` vector reproduced by BMv2; a wrong or unprogrammed CRC is detected by the startup check |
| B2 | headers, parser, transit, headend and egress in `router.p4`; `forwarder.py` messages and counters | `BMv2 P4 compile` green; `test_forwarding.py` extended: headend, transit, egress, enforce and monitor, malformed, unknown algorithm, missing header, epoch and routeID mismatch; every message refused when malformed (`potstate fail`) |
| B3 | Containerlab end-to-end run of `p4lang-polkapot01` to `03` with BMv2 as a dataplane | same counters as the other backends; captures checked with `pothop.py`; legacy `p4lang-rout180`/`181` still green |
| B4 (optional) | BMv2 as one more node in TC-HET | only if B3 shows that BMv2 can run on veth links in the test VM's time budget; otherwise recorded as not done |

Evidence goes to `docs/research/pot/evidence/bmv2/`, with CI and two VM passes, as for the other backends.

## Stage T: Tofino (after B2 at least)

**Verified facts** (code read):
- `integration/pot` has the unicast PolKA program for Tofino. `master` adds mPolKA for Tofino 1 and 2 and tunnel counters (#48). `integration/pot` does not have those yet: 311 commits of `master` are missing there, including #48 and the RARE history import.
- `ig_ctl_polka.p4` uses `CRCPolynomial<bit<16>>` with a compile-time default. `polkapoly` reprograms it as one global entry, so a switch has one nodeID.
- `cfg/p4lang311.ini` is the PolKA test profile. It boots a Tofino model image under QEMU, which the test VM cannot run (no KVM).

**Design (proposed):** the BMv2 program, ported to TNA.
- **Transit CRC:** CRC-32C is a fixed `CRCPolynomial<bit<32>>` (0x1EDC6F41, reversed, init and final XOR 0xFFFFFFFF), so nothing is programmed at runtime.
- **Two hashes in sequence:** the transit CRC depends on the decoded index. The PolKA hash, the XOR and the CRC-32C hash run one after the other, so at least two hash stages are expected.
- **Controller:** new `rare/api/potport.py`, `potprof.py` and `potroute.py` modules, called by `message_loop.py`. Counters are read over BfRuntime. The tokens are announced per compiled profile, only when the compile flag is set (ADR-0006 section 7).
- **New compile profile:** `c-polka-pot.sh` (`-DHAVE_POLKA -DHAVE_POLKA_POT`).
- **New test profile:** `cfg/p4lang3xx.ini`.

**Unverified, measured in T1, not assumed:**
- stage count, PHV use, hash units and SRAM/TCAM with PoT and PolKA and the rest of the PolKA profile;
- whether recirculation is needed;
- whether all of it fits on Tofino 1 as well as Tofino 2.

If it does not fit, the result is recorded, and the options come back for a decision. Options would be a PoT profile without unrelated features, or transit and headend only on Tofino. Nothing is reduced silently.

**Steps:**

| Step | Delivers | Acceptance (#17) |
| --- | --- | --- |
| T0 | `master` synchronized into `integration/pot` | its own integration PR; the whole PoT regression (CI, TC-HET) green after it |
| T1 | P4 and `c-polka-pot.sh` | `bf-p4c` compiles for Tofino 1 and 2; stage, PHV and hash-unit report attached |
| T2 | controller modules, `tofino-model` runner | golden vectors reproduced in `tofino-model`; message and counter tests as in B2 |
| T3 | hardware run | an ASIC run with a measured rate, or recorded as not available |

## Decisions needed from the maintainers

1. **BMv2 in the PoT initiative.** Stage B and a new issue for it. `dataplanes/bmv2.md` left this open.
2. **T0.** Synchronize `master` into `integration/pot` before any Tofino work. This is a large merge, with the RARE import and the rebranding. `master` itself is not changed.
3. **Toolchain.** The Tofino SDE (`bf-p4c`, `tofino-model`) is licensed and is not on the test VM. Who provides it, which version (the scripts in `misc/p4bf` use SDE 9.13.4), and on which host does it run? Is there access to a Tofino switch for T3?
4. **Tofino roles in the first step.** Headend, transit and egress (proposed: all three, because the egress check is a table match and a compare), or transit and headend only.
5. **BMv2 in TC-HET (B4).** Should it be attempted, and should it be a CI job (not required)?

No ADR is proposed. If an implementation step finds that a target cannot follow ADR-0006, for example a counter it cannot report, an amendment comes back for approval before the code.

## Out of scope

- Shamir (M4, #19) and PathSec (M5).
- Performance on BMv2.
- Any change to label steering (ADR-0008).
- ADR-0007, which stays pending.
- `master`.
