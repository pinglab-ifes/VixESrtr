# ADR-0009 phase 1: protected prefixes left to a covering route, reproduced

What and why: [ADR-0009](../../../../adr/0009-pot-protected-prefix-continuity.md), issue #67. This phase changes no forwarding. Its tests assert the gap as it exists today, and their runs are the evidence kept before any change, as in [ADR-0008 phase 1](../adr-0008-phase1/README.md). Phases 2 and 3 invert the assertions.

ADR-0009 asks for regression tests 1, 3 and 5 with a covering route, on Java, one C engine and BMv2.

| Test | Java | C engine (p4udp) | BMv2 |
| --- | --- | --- | --- |
| 1. PoT tunnel down, then up | `mpls-polkapot16`: **gap reproduced** | `p4lang-polkapot04`: **gap reproduced** | `p4lang-polkapot04` end to end (CI `bmv2-e2e`): **gap reproduced** |
| 3. Controller reconnection | not applicable (no dataplane connection) | `p4lang-potreconn01`: **not reproduced** in 6 runs (see below) | `test_pot.py` H2 (the `myaddr4_del` Java sends after a reconnection) and H6 (connection closed): **gap reproduced** |
| 5. Ownership of a key | not applicable | `misc/pot/ownership.py`: **gap reproduced** in all four cases | `test_pot.py` H2 to H5: **gap reproduced** in all four cases; three of them also end `forwarder.py` |

## The tests

**Topology of test 1 (`p4lang-polkapot04`).** The headend of `p4lang-polkapot01`, reduced:
- r1 controls the dataplane r2. r3 is the PoT egress (enforce), r4 the source.
- r4's traffic to 2.2.2.203 and 4321::203 reaches r1 over r4's PolKA tunnel. The dataplane encapsulates it into the PoT tunnels tun11 and tun12 (`potroute`).
- After the gate, r1 gets the covering routes 2.2.2.0/24 and 4321::/16, by plain IP to r3.
- r3 answers by plain IP, so only the direction r4 to r3 depends on the tunnels.

`mpls-polkapot16` is the same topology without a dataplane: r1 forwards in software.

**Phases of test 1:**
- **steady:** the potroutes are installed and r3 verifies (pass).
- **down:** the tunnels are shut on r1, and r4 pings the protected prefixes.
- **up:** the tunnels come back.

**What the tests assert in the down window (the gap):**
- the pings are delivered;
- r3's `pass` does not grow and `missing` stays 0: a plain IP packet never reaches its PoT verifier, so `enforce` never sees it;
- on p4udp, r1 shows both potroutes `deleted`;
- r3's capture (`mplscheck.py`) has plain IPv4 and IPv6 echoes from r4 to the protected prefixes, at least 5 each, and PoT echoes (0x88B5) in steady and up.

**Test 3 (`p4lang-potreconn01`, run with `cfg/p4lang5r.ini`):**
- `p4lang-polkapot04` runs until its steady phase.
- r1 then clears its p4lang connection while r4 pings the protected prefixes every 100 ms.
- The engine exits when its controller closes the connection. `misc/pot/respawn.sh` starts it again, and Java programs it from scratch.
- **Asserted:** one more negotiation, both potroutes installed again, r3 verifying again, no `fail`.
- **Recorded, not asserted:** the plain echoes that reach r3 during the reprogramming. That window depends on timing.
- With `RESPAWN_LOG` set, the engine's own log keeps every command it received, in order.

**Test 5, C engine (`misc/pot/ownership.py`):**
- A scripted controller plays the Java side of the connection for p4udp.
- The protected key is 10.9.9.0/24, covered by 10.9.0.0/16 by plain IP to the same neighbour.
- Each case installs an entry on the key, sends a delete of another kind, and sends a frame to 10.9.9.9.
- This evidence was taken with the phase 1 version of the script (in PR #71), which asserted the gap. Since phase 3 the same script asserts the refusal, so `pass.sh` no longer reproduces this row.

**Test 5 and test 3, BMv2 (`misc/p4bmv2/test/polka/test_pot.py`, section H):** the same cases through the real `forwarder.py --pot` and `router.p4`. Each case starts from an empty switch and a new forwarder. H6 closes the control connection.

## Results

The passes ran on the VM without root, at `de3dd976a2` with a clean tree, with `pass.sh` (two passes, 2026-12-23 20:53 and 20:57 UTC). BMv2 section H ran at `fc76ca9563`; `test_pot.py` has not changed since.

| | run 1 | run 2 |
| --- | --- | --- |
| tests passed (5 tester runs + ownership) | 6 of 6 | 6 of 6 |
| pot counters (`pot-expect.py`) | 4 tests, 0 failed | 4 tests, 0 failed |
| captures (`mplscheck.py`) | ok | ok |
| plain echoes to the protected prefixes at r3, down window: Java (IPv4 / IPv6) | 6 / 5 | 10 / 6 |
| same, p4udp | 10 / 10 | 10 / 10 |
| same, control without covering routes | 0 / 0 | 0 / 0 |
| same, during the reconnection (p4udp) | 0 / 0 | 0 / 0 |
| PoT echoes at r3, reconnection test (IPv4 / IPv6) | 174 / 85 | 175 / 85 |
| ownership, p4udp | 11 checks, 0 failed | 11 checks, 0 failed |

**BMv2 (`bmv2-test_pot.txt`):** 162 checks, 0 failed. Section H has 9 of 9.

**BMv2 end to end (`p4lang-polkapot04`, CI run 51447177804 at `85af624a45`, artifact `bmv2-e2e-evidence-crc32c`):**
- 28 pings, 0 failed; `pot-expect` 0 failed.
- In the down window, both potroutes `deleted`, and r3's `pass` and `missing` do not grow.
- `pote2e.py` (plan `polkapot04`, BMv2's port captures): 10 packets to the protected prefixes left BMv2 on its port to r3 without proof of transit; headend PoT frames otherwise, 15 IPv4 and 15 IPv6 in the measured phase.
- r3's capture: 5 plain IPv4 and 5 plain IPv6 echoes from r4 to the protected prefixes, and 35 PoT echoes per family.

In that run, the runner did not yet apply `pote2e.py` to `polkapot04` (it did for `polkapot01`–`03` only); the figures above come from `pote2e.py` and `mplscheck.py` run on the artifact. `run_pot_e2e.sh` now runs it for `polkapot04` too.

The first CI attempt failed for a reason outside the test: the BMv2 node waited for six interfaces and `polkapot04` gives it four, so the lab never started. `tst2clab.py` now writes the number to `dp/ports`, and `dp-entry.sh` and `dp-capture.sh` use it (6 by default).

### Test 1: the covering route carries the protected traffic

Java and p4udp behave alike. The engine log (`messages.txt`) shows the exact sequence on p4udp:

```
rx: 'potroute4' 'add' '2' '2.2.2.203' '32' ...          steady
rx: 'route4' 'add' '2.2.2.0' '24' ... '1.1.1.2' ...      covering route configured
rx: 'potroute4' 'del' '4' '2.2.2.203' '32' ...          tunnels shut: the potroute goes
                                                         (the covering route stays)
rx: 'myaddr4' 'add' '2.2.2.203' '32' '-1' '1'           tunnels up: punt first,
rx: 'potroute4' 'add' '6' '2.2.2.203' '32' ...          then the potroute (ADR-0006 section 4)
```

**The control** (`control-nocover`, derived by `pass.sh`) is `p4lang-polkapot04` without the covering routes. The same window drops (`tping 0`), and no plain echo reaches r3. So the covering route is what carries the traffic: the window is not open by itself.

### Test 3 on p4udp: no window, in this topology

In all 6 runs (3 while developing, 1 in a pass that was not kept, and the 2 passes kept), Java programmed the restarted engine in the same order:

```
respawn: start 1
rx: 'myaddr4' 'add' '2.2.2.203' '32' '-1' '1'
rx: 'potroute4' 'add' '4' '2.2.2.203' '32' ...
rx: 'myaddr6' 'add' '4321::203' '128' '-1' '1'
rx: 'potroute6' 'add' '5' '4321::203' '128' ...
rx: 'route4' 'add' '2.2.2.0' '24' ...
rx: 'route6' 'add' '4321::' '16' ...
```

- The punt and the potroute arrive before the covering routes, and no delete of a protected key is sent.
- An engine that restarts has empty tables, so nothing covers the protected prefixes before their punt.
- No plain echo reached r3, out of about 200 echoes sent during the reconnection.

The B3 observation (the `myaddr4_del` of a protected prefix after a reconnection, ADR-0009 Context) was made on BMv2, where the switch keeps its tables while the forwarder reconnects. It is not reproduced here with a C engine. ADR-0009's reconnection rules (section 4) still apply, because the order above is a property of this run, not a rule the code enforces.

### Test 5 and BMv2 test 3: deletes by key

| Case | p4udp | BMv2 |
| --- | --- | --- |
| `myaddr4_del` on a potroute key (what Java sends after a reconnection) | entry gone, frame plain | entry gone, frame plain; `forwarder.py` exits |
| `droproute4_del` on a potroute key | entry gone, frame plain | entry gone, frame plain; `forwarder.py` exits |
| `route4_del` on a potroute key | entry gone, frame plain | entry gone, frame plain; `forwarder.py` exits |
| `potroute4_del` on a punted key | answered ok, punt gone, frame plain | answered ok, punt gone, frame plain; forwarder still connected |
| control connection closed (BMv2 H6) | not applicable (the engine exits) | every PoT entry removed, frame plain by the covering route |

**On BMv2, `forwarder.py` exits** in the first three cases. It deletes the key from `tbl_ipv4_fib_lpm` (the potroute's entry) and then from `ig_ctl_ipv4b.tbl_ipv4_fib_lpm`, where the key does not exist. That raises an unhandled P4Runtime error (`StatusCode.UNKNOWN`). The lease then stops, but the entry that mattered is already gone, and the covering route stays.

This is part of ADR-0009 section 3 (ownership), and phase 3 covers it: a delete of another kind must be refused and counted, not applied.

## Side finding (not ADR-0009): a tunnel's exported first hop is not refreshed

While building `p4lang-polkapot04`, the covering routes were first in r1's configuration from the start. The gate then failed: r3 never reached 2.2.2.204 through the legacy tunnel tun21 to r4.

The engine log (`side-stale-polroute`, derived by `pass.sh`, and `messages.txt`) shows why:

```
rx: 'route4' 'add' '2.2.2.0' '24' '<r3>' '1.1.1.2' ...
rx: 'polroute4' 'add' '2.2.2.204' '32' '<r3>' '1.1.1.2' ... '00000000000000000000000000000000'
```

- tun21's route was exported with the first hop of r3 (1.1.1.2 on sdn1). When the tunnel came up, its destination 2.2.2.104 was still reached through the covering 2.2.2.0/24.
- The export was not refreshed when the IGP learned 2.2.2.104/32 through sdn2. No `polroute4_mod` follows, even 10 s later.
- The engine then sends tun21's traffic to r3, in a PolKA header with routeID 0, and r3 drops it.
- r1's own pings to 2.2.2.204 still work: they are not forwarded by the engine.

This is reproduced in both passes:
- `r1 tping 100 2.2.2.204` passes;
- `r3 tping 0 2.2.2.204` and `r4 tping 0 2.2.2.203` pass;
- the captures are in the archives.

It was seen on a legacy PolKA tunnel. A PoT tunnel resolved the same way would presumably be exported towards the wrong first hop too, and its verifier would then count the path deviation; that is inferred, not tested. It is outside ADR-0009: issue #72, fixed afterwards (the export now compares the tunnel's result too; `p4lang-polkapot07` and `p4lang-polkapot08` test it, the latter with PoT tunnels). This evidence records the behaviour before the fix.

## Files

| File | What |
| --- | --- |
| `pass.sh` | one unprivileged pass: the 5 tester runs (2 derived), the ownership script, `messages.txt`, `SHA256SUMS` |
| `run1/`, `run2/` | the text results of both passes: `env.txt`, `summary.txt`, `messages.txt`, `pot-expect` and `mplscheck` per test, the ownership output, `SHA256SUMS` |
| `run1.tar.xz`, `run2.tar.xz` | both passes complete: tester logs, `.pot` files, captures, the engines' logs, the derived tests |
| `bmv2-test_pot.txt` | `misc/p4bmv2/test/polka/run_pot.sh` output, sections A to H |

To run a pass, from the repository root, after building `src/rtr.jar` and `binTmp/p4udp.bin`:

```
docs/research/pot/evidence/adr-0009-phase1/pass.sh /tmp/adr9-run
```

BMv2 section H: `misc/p4bmv2/test/polka/run_pot.sh` (Docker). The BMv2 end-to-end run of `p4lang-polkapot04`, as root:

```
misc/p4bmv2/test/polka/e2e/run_pot_e2e.sh /tmp/adr9-e2e p4lang-polkapot04:crc32c:pot
```

BMv2 end to end without the CI, as root: the command above.

CI runs:
- `mpls-polkapot16` with `mplscheck.py` in the Java PolKA job;
- `p4lang-polkapot04` on every C engine;
- `p4lang-potreconn01` and `ownership.py` in the p4emu job;
- section H in the BMv2 job;
- `p4lang-polkapot04` end to end in `bmv2-e2e`.
