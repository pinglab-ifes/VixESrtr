# Evidence: CRC4EVER in the shared p4emu engine, validated for p4udp (#14)

Collected on the remote Linux test VM (Ubuntu, kernel 7.0, clang 21, JDK 25) on 2026-12-20. Branch `feature/pot-engine-crc4ever` on top of `integration/pot` 8142e08085. The tests and how to run them are described in `../../selftests.md`; the engine parts are listed in `../../dataplanes/libpcap.md`.

Files in this directory:

- `p4potvec.txt`: the conformance runner over `misc/forward/pot_vectors_crc4ever.txt`, one line per vector, and the host versions;
- `<test>.pot`: what the test captured, and the `pot-expect` lines it is checked against;
- `p4lang-polkapot02-r3-eth1.pcap`, `p4lang-polkapot02-r4-eth1.pcap`: frames on the links from the p4emu dataplane to r3 and r4 during the measured phase; `potdump.txt` is their decoding with `misc/pot/potdump.py`;
- `regression.txt`: the tester summaries of the regression runs;
- `p4lang-polkapot03-before-fix.txt`: the same test against the Java of a819e251b2 (before the fallback fix): it fails.

## Conformance

62 vectors, 0 failed, 2 skipped, and `pot fallback: ok` (18 checks, see below). The skipped ones are headends with an MPLS inner packet; the runner installs IPv4 and IPv6 routes only. Forward vectors are compared byte for byte, except the TTL and inner bytes for headends (the runner builds its own inner packet). Verdicts and drop reasons are compared with what the engine reports in `potport_cnt` and `potprof_cnt`.

## End to end over p4udp

| Test | Result | What it shows |
| --- | --- | --- |
| p4lang-polkapot01 | success, 29 checks | the engine encapsulates for the r1 headend (`potroute4/6`, each acknowledged `installed`); r3 (Java) verifies, pass > 0, missing 0 |
| p4lang-polkapot03 | success, 34 checks | no installation with a covering route: r1's pot tunnels are not exported and 2.2.2.0/24, 4321::/64 point to the legacy tunnel to r4; the prefixes are punted (`fallback` `not-offloaded`), Java encapsulates, r3 verifies (pass 15 and 15, missing 0); no potroute sent (answers ok 1, the potport) |
| p4lang-polkapot02 | success, 47 checks | transit: 10 frames updated on the port to r3, verified by r4 (Java); egress: 2552 frames pass profile 111 in the engine; negatives in enforce: profile 113 route-mismatch 10 and plain PolKA on the protected route missing 10, both pings 0 |

From the captures: r3 sends profile 201 towards r4 with TTL 255 and an all-zero body (`r3-eth1`); r4 receives it after the r1 dataplane with TTL 254 and body `9fa5b45b` (`r4-eth1`), which is r4's expected proof for path (r1, r4) in `show polka pot profiles`. The dataplane-encapsulated frames to r3 (profile 101, routeID 0) leave r1 with TTL 254.

## Fail closed: no fallback to a covering route

Found in review of the first version of this pull request: a PoT route that the dataplane did not install, refused, or never answered left its prefix without a route in the dataplane, so a less specific route could forward the traffic as plain IP, without proof. Now:

- Java exports a PoT route that is not offloaded as a punt (`myaddr`): no capability, tunnel not exported, tunnel not resolved;
- a new `potroute` is preceded by a punt of its prefix, which the accepted `potroute` replaces;
- after `fail` or no answer, Java punts the prefix again (once per operation) and shows it as `fallback`;
- the engine replaces a refused addition or change with a punt and removes the prefix on a refused deletion, provided the prefix and VRF parse.

Tests: `p4potvec` (engine, IPv4 and IPv6, with a covering route: refused add, refused change with a bad routeID and with an unknown algorithm all punt; accepted add and change encapsulate; withdrawal returns to the covering route; an unparsable prefix changes nothing; 4 refusals answered `fail`), `test pot message` (per-prefix forget, late answers stale) and `p4lang-polkapot03` end to end. Against the Java of a819e251b2, `p4lang-polkapot03` fails at `r3 tping 100 10 2.2.2.204 vrf v1 sou lo1`: r4's reply to 2.2.2.203 reached the r1 dataplane, took 2.2.2.0/24 back towards r4 as plain PolKA and never arrived.

The rejection path is tested in the engine and in Java separately: p4udp never refuses the messages Java sends, and the test dataplane (`potmockdp.py`) cannot carry a resolved tunnel, so no end-to-end test drives a real `fail` for a `potroute`.

## Regression on the same VM

| Suite | Result |
| --- | --- |
| `mpls-polka*` (21 PolKA and 10 PoT tests, Java dataplane) | 31 cases, 0 failed; PoT counter checks 10 tests, 0 failed |
| `p4lang-rout180`..`185` over p4emu (PolKA, mPolKA) | 6 cases, 0 failed |
| `p4lang-rout312`, `p4lang-rout357` over p4emu (also use PolKA) | 0 failed each |
| `p4lang-polkapot*` | 3 cases, 0 failed; counter checks 3 tests, 0 failed |
| `p4lang-potmock*` | 2 cases, 0 failed; counter checks 2 tests, 0 failed |
| unit: `test pot header`, `capability`, `crc4ever`, `profile`, `message`, `golden` | 37, 19, 17, 24, 67, 57 checks, 0 failed |

All of it ran on the final build (clean `d.sh`, `cj.sh`, `cp.sh`, `c.sh`), after the fallback fix.

## Found while testing

- The engine reported its PoT counters every 15 seconds, with the slow counters. The tests read them sooner and saw zeros, while a debug build showed the engine verifying every frame. They are now reported every second, like the port counters; the tables are small.
- A PolKA tunnel without `tun domain` sends routeID 0 and is routed hop by hop as IP, so a PoT profile on it ends at the first dataplane. The engine dropped such frames as unknown-profile (fail-closed). The transit test uses `tun domain`, as `p4lang-rout180` does for its transit tunnel.
- `put32msb` evaluates its value argument once per byte. Passing the proof computation to it directly gave a wrong proof in all but the first byte; the conformance runner caught it before any end-to-end run.
