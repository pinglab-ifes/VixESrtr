# TC-HET: heterogeneous end-to-end interoperability test (proposed)

Status: **Proposed**, for maintainer review, tracked in #51. Nothing here is implemented. It needs no architectural change: it uses the tester and the dataplane profiles that already exist.

## Goal

Every CRC4EVER backend has been validated alone: Java, p4udp, p4pcap, p4dpdk, p4xsk and p4xdp, each in a topology where it is the only dataplane. That shows each one reproduces the golden vectors. It does not yet show that they interoperate on one path. That means:
- a proof started by one implementation is updated by the others;
- it is verified by yet another;
- the result is identical whatever the mix.

TC-HET (`testing-strategy.md`) checks exactly that. Its acceptance criterion in M3 is "TC-HET green for at least Java + p4emu + XDP". This proposal covers Java, p4pcap, p4dpdk, p4xsk and p4xdp. Tofino is left out until it has CRC4EVER.

## What already makes it possible (verified)

- **Several images:** the tester takes several dataplane images in one run: `test tester <test> other <ini> other <ini> ...` (`userTester.java`, `others`).
- **Choosing an image per router:** `addother <router> ... feature <tokens>` picks an image whose feature line has all the tokens (a random one if several match). Each profile's line starts with its own name (`udp`, `pcap`, `dpdk`, `xsk`, `xdp`), so a test can pin the backend of each dataplane router: `addother r4 controller r3 v9 9080 - feature dpdk polka`.
- **A missing image:** if the run lacks the image a router needs, the tester reports the test as not applicable. It is not a failure, so the same test file runs in every CI job.
- **One namespace:** all launchers run inside one network namespace, and the veth names carry the launcher's pid. Several dataplanes of different kinds can therefore share one run. p4xsk and p4xdp attach their XDP programs to different veths.
- **The rest exists:** counter checks (`pot-expect.py`), the "Java counters stay at zero" assertion, captures, and the proof decoder (`potdump.py`).

## Proposed topology

One chain of PolKA nodes, every node a different implementation, each dataplane node with its own Java controller as in `p4lang-polkapot0x`:

```
  hA ── J1 ── D1 ── D2 ── D3 ── D4 ── J2 ── hB
       java  pcap  dpdk  xsk   xdp   java
```

- `J1`, `J2`: Java routers (the reference), headend or egress.
- `D1`..`D4`: dataplane routers, each controlled by its own Java router (`C1`..`C4`, not drawn), pinned to its backend with `feature <name>`.
- `hA`, `hB`: hosts in vrf v1 that send the traffic.
- The PoT tunnel follows the whole chain, so its routeID goes through every node.

## Test cases

The roles rotate, so that every backend is headend, transit and egress at least once, on IPv4 and IPv6:

| Test | Headend | Transit | Egress | Checks |
| --- | --- | --- | --- | --- |
| `p4lang-polkahet01` | J1 (Java) | pcap, dpdk, xsk, xdp | J2 (Java) | Java verifies what four C/eBPF hops updated |
| `p4lang-polkahet02` | D1 pcap (potroute) | dpdk, xsk | D4 xdp | C engine encapsulates, eBPF verifies |
| `p4lang-polkahet03` | D4 xdp (potroute) | xsk, dpdk | D1 pcap | eBPF encapsulates, C engine verifies; reverse direction |
| `p4lang-polkahet04` | J2 (Java) | xdp, xsk, dpdk, pcap | J1 (Java) | the reverse of 01: every backend transits towards another port and next index |
| `p4lang-polkahet05` | J1 | the same chain, one transit taken out of the path (detour) | J2 | route-mismatch or fail at the egress, enforce drops, monitor delivers |

In each test:
- **Pass:** at the egress, the expected profile counts `pass > 0` and `fail = route-mismatch = missing = 0`.
- **Every transit counts:** every transit node's counter moves (`transit > 0`, in the dataplane's own table for D nodes).
- **No software fallback:** the Java counters of the dataplane nodes stay at zero over the measured phase, as polkapot02 asserts today.
- **Identical proof:** the capture at the egress shows the proof the golden vector generator computes for that path (`test pot vectors`). A short extension of the generator gives that value for an arbitrary node list. It is the one new piece of code, and it is test-only.
- **Legacy:** plain PolKA tunnels over the same chain still work (a `p4lang-rout180`-style ping).
- **MTU:** pings at 1468, the PoT limit on every backend (#34), so the result does not depend on which backend is the headend.

## How it runs

- **A new CI job,** `selftest-heterogeneous`, run with sudo (p4xsk and p4xdp need it), building every dataplane and running `p4lang-polkahet0x` with all four profiles:
  `sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -jar rtr.jar test tester p4lang-polkahet other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-xsk.ini other p4lang-xdp.ini retry 3`
- **DPDK in CI** runs with `--no-huge`, as today. There is one DPDK instance per test, so memory is not an issue.
- **On the VM:** two passes, the same way as for each backend, with a pass script run with sudo.
- **Expected cost:** about 13 Java processes and 4 dataplanes per test. This fits the CI runner; on the VM (7 GiB) it needs checking.

## Open points for the maintainers

1. **Scope:** the five tests above, or only `polkahet01` to `03` first, which already meet M3's criterion.
2. **CI:** whether the new job should be a required check on `integration/pot`, or informational until it is stable.
3. **Generator:** the extension of `test pot vectors` for an arbitrary node list (test code only). Alternatively, the expected proof can come from the Java egress verdict alone.
4. **TC-HET and Containerlab:** whether this tester-based TC-HET closes the M3 criterion, with M7 (Containerlab) reproducing it outside the tester later as planned.
5. **Tofino:** Tofino stays out until it has CRC4EVER. p4udp could join as a sixth node at no cost, if wanted.
