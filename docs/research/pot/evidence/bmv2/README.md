# CRC4EVER on BMv2: evidence

Issue #61 (M3). Plan: [crc4ever-bmv2-tofino-proposal.md](../../crc4ever-bmv2-tofino-proposal.md), stages B1 to B4. This directory grows with each stage.

## B1: CRC-32C on BMv2 `crc32_custom`

**Question.** Can BMv2 compute both CRC4EVER hashes with the parameters CRC4EVER uses? Those are CRC-32C (polynomial 0x1EDC6F41, initial value and final XOR 0xFFFFFFFF, reflected input and output), the hop `CRC32C(nodeID ‖ out ‖ proof)`, and the 0x02 seed `CRC32C(profile ‖ routeID)`.

**How.**
- `misc/p4bmv2/test/polka/pot_hash.p4` makes the two `hash()` calls that `router.p4` will make. Each call is its own BMv2 calculation.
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
- BMv2 `crc32_custom` computes CRC4EVER's CRC-32C exactly, for the hop and for the seed. Reflection and the initial and final values are parameters of the calculation.
- **Every calculation must be programmed by the control plane.** Each `hash()` call is a separate calculation. If one is left unprogrammed, it silently computes a different CRC (the CRC-32 default) and packets still flow. The forwarder therefore has to program and confirm both calculations before it installs any PoT entry, as it already does for the PolKA `crc16_custom` (fail closed; see `test_failclosed.py`).
- The prototype's hash (CRC-32 IEEE over the proof only) gives different values, which confirms that it is not wire-compatible with our format.

**Not established yet.** Header parsing, the transit, headend and egress logic, messages and counters (B2), and end-to-end runs (B3, B4).
