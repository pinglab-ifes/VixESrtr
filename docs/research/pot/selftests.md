# Proof of transit self-tests (Java, CRC4EVER)

Status: slice 4 of #12, then the p4emu engine (#14). These tests are permanent: CI runs them on every change to `src/` or `cfg/` (job *PolKA self-tests (Java)*, and *PolKA dataplane self-tests (p4emu)* for the p4emu conformance and offload tests).

## How they work

Each test is a freeRtr tester file. The routers are emulated, connected by UDP links, and use the Java dataplane unless the test says otherwise. A test passes in two stages:

1. **Behaviour**: `tping` checks that each tunnel delivers (100) or drops (0) as the scenario expects.
2. **Counters**: the test ends with `rN output show polka pot counters` and an `output ../binTmp/<test>.pot` block. That block holds the captured tables and `pot-expect` lines, for example `pot-expect r4 skip pass=0 route-mismatch>0`. `.github/scripts/pot-expect.py` checks every expectation; a missing `.pot` file is a failure.

The second stage matters: a ping can succeed for the wrong reason. During development, a tunnel subnet leaked into the IGP, so pings reached the far end over plain IP. The tester reported success; the counter check failed. The topology now advertises only loopbacks and links (`justadvert`), so a tunnel address is reachable through its tunnel alone.

Each test first waits for the IGP, in three steps: every router reaches every other router's loopback; every pair of neighbours reaches each other's loopback with TTL 1, so the direct route is in place (in `mpls-polkapot04` the r1-r2 pair must fail that ping, so the detour through r3 is in place); then the test waits 7 seconds, longer than the 5 seconds after which a PolKA headend recomputes its first hop. It then pings through a tunnel, runs `clear polka pot counters` and repeats the scenario, so the `.pot` file shows only the measured phase.

Reachability alone is not a sufficient gate, and neither is a ping through a PoT tunnel. If the r1-r3 adjacency comes up before r1-r2, r1 first reaches r2 through r3, and a tunnel that computed its first hop in that window keeps it for up to 5 seconds: a real detour, which PoT reports. Under enforce the gate ping is dropped and retried until the path is right, but under monitor it is delivered, so the gate passes on the detour. Regression runs on 2026-12-20 showed exactly this: `mpls-polkapot03` and `mpls-polkapot07` (monitor) counted 5 `fail` on the correct tunnel four times (03 once, 07 three times). The two 07 failures captured in full both show the first ping of the measured phase arriving at r4 with a TTL one lower and the proof of r3 alone, while no lsrp adjacency went down. `mpls-polkapot04` once counted nothing, because r1 had no route to r2 yet.

## Topology

`mpls-polkapot01` to `08` share one topology, generated so that every test describes the network the same way:

```
r1 ------ r2
|       /  |        links: r1-r2, r1-r3, r2-r3, r2-r4, r3-r4
|     /    |        PolKA node index = router number
|   /      |        lsrp4/lsrp6 with segment routing, polka on every link
r3 ------ r4
```

r1 is the headend, r4 the egress. Reverse tunnels from r4 to r1 are legacy PolKA unless the test says otherwise. Each scenario uses its own profile ID, so its counters are separate from the others'.

## Tests

| Test | Scenarios | Expected |
| --- | --- | --- |
| mpls-polkapot01 | correct path r1-r2-r3-r4 and r4-r2-r1, PoT in both directions; inner IPv4, IPv6 and MPLS (pseudowire over the PoT tunnel); IPv4 and IPv6 underlay | all pings 100; egress profiles pass; transit counted on r2 and r3 only |
| mpls-polkapot02 | skip (r3 left out), add (r3 added), reorder (r3 before r2); policy enforce | pings 0; route-mismatch>0, pass=0 per scenario; correct tunnel passes |
| mpls-polkapot03 | same as 02, policy monitor | pings 100; same counters as 02 |
| mpls-polkapot04 | detour: IGP metric makes r1 reach r2 through r3, routeID intact | ping 0; fail>0 with route-mismatch=0; r2 transit 0; control tunnel passes |
| mpls-polkapot05 | 13 crafted frames injected by r3 towards r4: genuine, flipped proof, modified routeID, wrong epoch, unknown profile, other algorithm, unknown algorithm, algorithm not enabled, wrong body length, PoT version 2, flags set, profile 0, PolKA version 1; packet capture on r4 | exact counters: pass 1, fail 1, route-mismatch 1, stale-epoch 1, alg-mismatch 1, unknown-profile 1, unsupported 2, malformed 5 |
| mpls-polkapot06 | removed PoT header (legacy on a protected route), unknown profile, epoch mismatch, unresolved path, algorithm mismatch, profile off; policy enforce | pings 0; one counter per scenario |
| mpls-polkapot07 | same as 06, policy monitor | missing, epoch, unresolved and algorithm deliver and count; unknown profile and off still drop |
| mpls-polkapot08 | legacy compatibility: r3 without `polka pot`; PoT through r3; legacy through r3, through PoT-enabled r2, to an egress without `polka pot`; legacy on a protected route | PoT through or to r3 dropped and never seen at r4 as plain PolKA; legacy delivered; legacy on a protected route refused as missing |
| mpls-polkapot09 | non-participating node: an Ethernet bridge between r2 and r3 | ping 100 and pass: CRC4EVER cannot see the bridge |
| mpls-polkapot10 | two different paths with the same routeID: a domain of 512 polynomials in which nodes 2 14 1 and 158 2 14 1 share a routeID; both egress profiles are `routeid-conflict` | legacy on that route dropped as missing (counted by both profiles); PoT with one of the profiles dropped as unresolved, never forwarded plain; unrelated legacy delivered |
| mpls-polkapot11 | ADR-0008 label steering, Java: chain r1-r2-r3-r4 with r2 a Java PoT headend; fixed segment routing labels (bases 16000 and 17000); r1 reaches 9.9.9.4 and 9999::4 with r4's node SID, and injects two echoes with label stacks [node SID r3, node SID r4] and [adjacency SID r2-r3, node SID r4]; r1 reaches 2.2.2.4 (r4, not protected) with the same node SID; control 8.8.8.4 routed by IP to r2 | the node SID traffic enters PoT (r4 passes, r3 counts transit, no labelled frame to 9.9.9.4 or 9999::4 after r2); the stack with r3's SID on top crosses as MPLS (remaining bypass); the adjacency stack passes exactly once; 2.2.2.4 stays MPLS and is delivered, r4 verifies nothing more; `show polka pot install` lists 16004 and 17004 steered, not the adjacency or other SIDs; `mplscheck.py` checks the stacks (phase 1 asserted the bypass here) |
| mpls-polkapot12 | ADR-0008 opt-out: mpls-polkapot11 with `polka pot label-steering disable` in v1 of r2 | nothing steered, the labelled traffic crosses as MPLS and r4 verifies nothing; the control still passes; `show polka pot install` lists v1:4 and v1:6 with their exposed prefixes |
| mpls-polkapot13 | ADR-0008 dynamics: the route of 9.9.9.4 into tun1 removed and added again, the profile removed from tun1 and set again, then the owner of 9.9.9.4 and 9999::4 moved from r4 to r3 and back, a labelled ping after each | steered, then 16004 back to swap and the ping unverified, steered again and verified, nothing steered without the profile, both steered again and verified; `show mpls forwarding` shows `pot-steer` while steered and the original swap to r3 otherwise; with r3 the owner, r3's node SIDs are steered instead of r4's, and back |
| mpls-polkapot14 | ADR-0008 topology reconvergence: mpls-polkapot11 plus r5, the IGP prefers r2-r5-r4 while tun1 goes r2-r3-r4; r2's link to r5 shut, then brought back, labelled pings to 9.9.9.4, 9999::4 and 2.2.2.4 at each step | 16004 and 17004 stay steered, their previous action follows the IGP (swap to r5, to r3, to r5); the protected pings are PoT at each step; no protected labelled frame towards r3 or r5; each unprotected echo crosses once |
| mpls-polkapot15 | ADR-0008 multiple VRFs: v2 on VLAN sub-interfaces of the same chain, its own lsrp4 (base 18000), tunnel tun2 and profile corr2; 9.9.9.4 in both VRFs, protected in v1 only; 7.7.7.4 protected in v2 | 16004 steered in v1, 18004 in v2, each for its own VRF; v1 pings pass corr only, v2 pings to 7.7.7.4 pass corr2 only; v2's unprotected 9.9.9.4 is delivered and counted by neither profile (no leak into v1's tunnel) |
| mpls-polkapot16 | ADR-0009 test 1 on Java: r1 a Java PoT headend with tun11 and tun12 to r3 (enforce), r4 the source; after the gate, covering routes 2.2.2.0/24 and 4321::/16 by plain IP to r3; the tunnels shut, then up | steady and up: r3 passes, `show polka pot protect` gives `java=pot`; down: the guard routes hold 2.2.2.203/32 and 4321::203/128 (`java=guard`), r4's pings are dropped and `guard-drop` grows, r3's pass does not grow and missing stays 0; `mplscheck.py`: no plain IP echo to the protected prefixes, PoT echoes otherwise. Phase 1 asserted the gap with this test (plain echoes in the down window) |
| mpls-polkapot17 | ADR-0009 test 2 on Java: mpls-polkapot16 with a second pair of PoT tunnels on the same path, tun13 and tun14; the operator moves each static route to them (new route first, then the old one out), then removes them | move: the prefixes stay protected, now on tunnel13 and tunnel14, r3 passes, no plain IP from lo1; remove: the prefixes leave the protected set (logged), the covering routes apply, and r4's pings from lo0 arrive as plain IP, as asked |
| mpls-polkapot18 | ADR-0009 test 8 on Java: mpls-polkapot16 with every profile of r1 and r3 in policy monitor | the assertions of mpls-polkapot16: under the guard a protected prefix is dropped under monitor as under enforce |
| p4lang-potmock01 | Common Message API against `misc/pot/potmockdp.py`, a test dataplane that announces `pot-v1` and answers by profile ID: ok (101, 102), fail (901), no answer (801), ok twice (701), another epoch echoed (601) | installed, failed with its reason, no-ack without resending before 30 s; the duplicate answer counted stale, the mismatched one counted mismatch; enforceability follows the installation; exact answer counters |
| p4lang-potmock02 | the test dataplane acknowledges profile 666, closes the connection, reconnects and no longer announces `pot-verify` | after the reconnection nothing of the old connection is installed, operation numbers continue, no `potprof` is sent, every profile is unenforceable (`not-ready`) |
| p4lang-polkapot01 | headend offload: p4lang-rout180 with PoT on the tunnels from the controlled router r1 to r3; p4udp announces `pot-v1` and CRC4EVER, so Java exports them as `potroute` and the C engine encapsulates | pings from r4, r5, r6 through r1 succeed; r3 (Java) verifies what the engine encapsulated (pass, missing=0); both potroutes `installed`, no failed, stale or unanswered message; the legacy tunnels stay offloaded (`dping`) |
| p4lang-polkapot03 | no installation, covering route: p4lang-polkapot01 with tun11 and tun12 not exported to the dataplane and less specific routes 2.2.2.0/24 and 4321::/64 over the legacy tunnel to r4 | pings through r1 to 2.2.2.203 and 4321::203 succeed through the Java software path; r3 verifies (pass, missing 0); r1 lists both prefixes as `fallback` `not-offloaded`; no `potroute` sent. Before the fix the reply to r3's ping from r4 took the covering route and the test failed |
| p4lang-polkapot04 | ADR-0009 test 1 on the dataplanes: the headend of p4lang-polkapot01 reduced to r3 (egress) and r4 (source); after the gate, covering routes 2.2.2.0/24 and 4321::/16 by plain IP to r3; the tunnels shut, then up | down: each potroute replaced by a punt on the same key (`dpprotect` `kind=punt reason=withdrawn`, no potroute row left), Java drops r4's pings (`guard-drop` grows), r3's pass does not grow and missing stays 0; up: the potroutes installed again (`kind=pot`) and verified; `mplscheck.py`: no plain IP echo to the protected prefixes; BMv2 end to end with the `pote2e.py` plan `polkapot04`, with the `res` phases (a lost controller leaves each potroute key as a drop, ADR-0009 phase 3). Phase 1 asserted the gap with this test |
| p4lang-polkapot05 | ADR-0009 test 2 on the dataplanes: p4lang-polkapot04 with tun13 and tun14 on r1; the static routes moved to them, then removed | move: potroutes installed on the new tunnels, the keys owned `pot` all along, no plain IP from lo1; remove: the potroutes deleted with their own message (`potroute_del`), the prefixes leave the protected set, r4's pings from lo0 arrive as plain IP |
| p4lang-polkapot06 | ADR-0009 test 8 on the dataplanes: p4lang-polkapot04 with every profile in policy monitor | the assertions of p4lang-polkapot04 |
| p4lang-polkapot07 | issue #72, legacy PolKA: p4lang-polkapot04 with r1's covering routes configured from the start, so the tunnels to r4 (tun21, tun22) first resolve through them, with r3 as first hop | once lsrp converged, the polroutes sent again with r4 as first hop (`_mod`); r3's traffic to r4's lo1 reaches r4 in PolKA, none comes back to r3 (`mplscheck.py`); r4's pings through the PoT tunnels pass, since r3's replies take tun21 and tun22 |
| p4lang-polkapot08 | issue #72, PoT: p4lang-polkapot07 with tun21 and tun22 made PoT tunnels (profiles q4 and q6, verified by r4) | the potroutes sent again with r4 as first hop and the proof for r4's route; r4 verifies (pass, fail 0, route-mismatch 0, missing 0); none of the frames comes back to r3 |
| p4lang-potreconn01 | ADR-0009 tests 3 and 4 on p4udp: p4lang-polkapot04 until steady, then r1 clears its p4lang connection while r4 pings every 100 ms; run with `cfg/p4lang5r.ini` (`misc/pot/respawn.sh` starts the engine again, empty; `RESPAWN_LOG` keeps its commands) | one more negotiation, potroutes installed again (`kind=pot`), r3 verifies, no fail; no plain IP echo to the protected prefixes; `misc/pot/guardorder.py` on the engine log: after the restart, the punt of each protected key is its first message and comes before any covering route |
| p4lang-polkahet01–07 | TC-HET ([tc-het-proposal.md](tc-het-proposal.md)): one chain r1 (Java) - pcap - dpdk - xsk - xdp - r10 (Java); the PoT path rotates so that every implementation is headend, transit and egress; IPv4 and IPv6, normal and 1468-byte pings; legacy PolKA tunnels back | the egress (Java or dataplane) passes, nothing else; every dataplane transit counts on its ingress port over the measured phase; potroutes installed and none in software; every controller's Java transit counters at zero |
| p4lang-polkahet12–15 | ADR-0008 label steering on the TC-HET chain, headend pcap, dpdk, xsk, xdp: besides the IP-routed destination, the headend routes lo1 of the far Java end into the PoT tunnel, which the IGP advertises with a segment routing label (fixed bases 16000 and 17000); two label stacks injected into the headend: [next node's SID, far end's SID] and [the headend's adjacency SID 16009, far end's SID] | the potroutes are installed; the steer row of the far end's node SID says `p4:mylabel`, no row for the next node's SID or the adjacency SID; the labelled and the IP-routed traffic are PoT on every hop, the adjacency stack too; the other stack crosses as MPLS (`pothop.py`: expected bypass; phase 1 asserted the bypass for all labelled traffic here) |
| p4lang-polkahet16–19 | ADR-0008 dataplane reconnection and removal, headend pcap, dpdk, xsk, xdp, run with `P4VETH_RESTART`: the headend's controller clears its p4lang connection before the gate, the dataplane starts again; after the measured phase (end marker) the profiles leave the headend's tunnels | one more negotiation in `show p4lang p4 status`; every answer of the headend's controller arrives and is valid (`fail`, `no-ack`, `unknown`, `mismatch`, `invalid` 0), but `stale` is not checked there: around the reconnection a potroute can change again before the restarted dataplane answers its first send, and that late answer counts as stale by design (#99); after the reconnection the PoT route is under the guard for 5 to 15 s, the IGP reconvergence rounded up to the 5 s check of the PolKA tunnel (expected, #103, ADR-0009); potroutes installed and labels steered again (`p4:mylabel`), the labelled traffic PoT on every hop; after the removal no steer row, and the labelled traffic crosses as MPLS with the far end's node SID and is delivered (`pothop.py`, after phase) |
| p4lang-polkahet32–37 | ADR-0009 phase 4, a covering route on TC-HET: 3.3.3.0/24 and 4321:3::/32 by plain IP next hops from the headend to the destination; headend pcap, dpdk, xsk, xdp, BMv2, Tofino 2. After the measured phase, the headend's PoT tunnels shut, then up; then `clear p4lang p4` and the dataplane restarted (`P4VETH_RESTART`). polkahet37 (Tofino headend) runs longer than 5 minutes, so its routers move the tester's scheduled reload to 15 minutes (#83) | down: no reply, `guard-drop` grows, the key held as a punt (`kind=punt reason=withdrawn`); up and after the restart: the potroutes installed again (`kind=pot`), `reconn` grew by 1, no `no-ack` or `stale`; the egress counts no `fail`, `route-mismatch` or `missing`; `pothop.py`: no measured frame crosses the protected region as plain IP, in the measured and the after phases |
| p4lang-polkahet08–11 | TC-HET negatives at a pcap, dpdk, xsk and xdp egress: route A in enforce, route B in monitor; correct proof, stripped PoT header, path deviation (route-mismatch); frames built by `potref.py` and injected next to the egress: genuine, one bit of the proof flipped, bypass of the node before the egress, stripped | A drops what B delivers; exact `fail` growth (2, or 1 without a transit node); missing and route-mismatch counted by the right profile; the egress's Java profiles at zero |
| p4lang-polkapot02 | transit and egress in the engine: r3 to r4 through r1 (`tun domain`); r3, r4, r5 to r1 ending at the engine (profile 111); negatives at the engine egress in enforce: profile 113 whose path (r5, r1) is not the route, and plain PolKA on the route profile 111 protects | transit counted on the r3 port, r4 (Java) verifies the proof the engine updated; profile 111 passes at the engine; route-mismatch on 113 and missing on 111, both pings 0; legacy tunnels and the legacy transit r6 to r5 still work |
| p4lang-polkaidx01–02 | issue #92, not PoT: p4lang-rout180, then r5 (01) or r3 (02, off the path) leaves the IPv6 IGP, so r1's IPv6 index table loses that node while the IPv4 one keeps it. A PolKA packet does not carry the address family, so the dataplane has one entry per index; Java exports one table per VRF, as the Java forwarder looks indexes up: IPv4 first, then IPv6 (mPolKA: the family with more connected indexes) | r6's IPv4 PolKA tunnel through r1 (index 5) still delivers 30 s later; before the fix the IPv6 `polkaidx_del` removed the entry and 01 lost every packet |

Unit checks (`test pot header|capability|crc4ever|profile`) cover the codec, the export rule, the arithmetic, and the collision search used in `crc4ever-limitations.md`.

## Running them

On a Linux host with JDK 21 or later, from `src/` after `./d.sh && ./cj.sh && ./cp.sh`:

```
java -Xmx1024m -jar rtr.jar test tester mpls-polkapot retry 1 < <(sleep 3000)
python3 ../.github/scripts/pot-expect.py --base . ../cfg/mpls-polkapot*.tst
```

The Common Message API tests need only Python 3:

```
java -Xmx1024m -jar rtr.jar test tester p4lang-potmock other p4lang-potmock.ini retry 1 < <(sleep 3000)
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-potmock*.tst
```

The p4emu tests need the binaries (`misc/forward/c.sh`). First the conformance runner, which feeds every golden vector (`golden-vectors.md`) to the shared engine and compares the forwarded frame byte for byte, the verdict and the drop counter; it exits non-zero on any failure (2 vectors with an MPLS inner packet at the headend are skipped: the runner builds IPv4 and IPv6 routes only). It also checks, for IPv4 and IPv6, that with a less specific route in place a refused `potroute` addition or change punts the prefix instead of forwarding it as plain IP, an accepted one encapsulates, and a message too broken to name its prefix changes nothing (`pot fallback: ok`):

```
cd .. && ./binTmp/p4potvec.bin misc/forward/pot_vectors_crc4ever.txt && cd src
```

Then the end-to-end tests:

```
java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang5.ini retry 1 < <(sleep 3000)
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst
```

Keep stdin open as shown: the router console closes its output when stdin reaches EOF.

The same tests run over the libpcap shell (`p4emu.bin`) with `cfg/p4lang-pcap.ini`. p4pcap needs real interfaces, so `misc/pot/p4veth.sh` gives each tester link a veth pair, one end bridged to the UDP link by `pcapInt.bin` (built by `misc/iface/c.sh`), the other opened by p4pcap. Veths and raw sockets need privileges, so the whole tester runs in a user and network namespace (`misc/pot/netns-tester.sh`); the host network is not touched and the veths vanish with the namespace. On Ubuntu this needs `kernel.apparmor_restrict_unprivileged_userns=0`:

```
../misc/pot/netns-tester.sh bash -c "java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-pcap.ini retry 1 < <(sleep 3000)"
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst
```

The DPDK shell (`p4dpdk.bin`) runs the same way with `cfg/p4lang-dpdk.ini`. `p4veth.sh dpdk` opens the veth ends with DPDK's AF_PACKET driver (`--no-pci --in-memory`), so no NIC is bound. It uses hugepages when at least 256 are free, otherwise `--no-huge`. It needs the DPDK runtime and its AF_PACKET driver (on Ubuntu, `dpdk-dev` and `librte-net-af-packet26`):

```
../misc/pot/netns-tester.sh bash -c "java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-dpdk.ini retry 1 < <(sleep 3000)"
```

The AF_XDP shell (`p4xsk.bin`) runs with `cfg/p4lang-xsk.ini`. `p4veth.sh xsk` opens the veth ends with AF_XDP sockets in native XDP mode, or generic with `P4VETH_XDP=skb`. Loading the XDP program needs `CAP_BPF` in the host's user namespace, so run the wrapper with sudo. It then makes only a network namespace, and afterwards gives the files it created as root in the repository back to you:

```
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xsk.ini retry 1 < <(sleep 3000)
```

The eBPF dataplane (`p4xdp`) runs with `cfg/p4lang-xdp.ini`, also with sudo. `p4veth.sh xdp` attaches `p4xdp_kern.bin` in native mode, and `p4xdp_pass.bin` to the tester side of each veth. The profile has p4xdp's own feature list, so the tester reports the mPolKA tests as not applicable. Its conformance runner needs root too, and so does `misc/pot/p4xdp-exit.sh`. That script checks that the program leaves the interfaces when the user process is killed or loses its controller, and that the netlink fallback announces no PoT (#84):

```
sudo binTmp/p4xdpvec.bin misc/forward/pot_vectors_crc4ever.txt binTmp/p4xdp_kern.bin binTmp/p4xdp_krno.bin
sudo misc/pot/netns-tester.sh misc/pot/p4xdp-exit.sh binTmp
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xdp.ini retry 1 < <(sleep 3000)
```

TC-HET runs every dataplane at once, one tester run per test, with sudo, and captures every dataplane port for the hop-by-hop check (`misc/pot/pothop.py`, which recomputes routeID, next hop, proof and TTL with `potref.py`). `docs/research/pot/evidence/tc-het/pass.sh` does all of it on the VM; for one test:

```
mkdir -p /tmp/cap/p4lang-polkahet02
sudo env "PATH=$PATH" P4VETH_PCAP=/tmp/cap/p4lang-polkahet02 ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkahet02 other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-xsk.ini other p4lang-xdp.ini retry 1 < <(sleep 3000)
cp ../binTmp/p4lang-polkahet02-r1-eth1.pcap ../binTmp/p4lang-polkahet02-r10-eth1.pcap ../binTmp/p4lang-polkahet02.pot /tmp/cap/p4lang-polkahet02/
python3 ../.github/scripts/pot-expect.py --pot /tmp/cap/p4lang-polkahet02/*.pot
python3 ../misc/pot/pothop.py /tmp/cap/p4lang-polkahet02
```

The `p4lang-polkahet*` tests are generated by `misc/pot/genhet.py` (`python3 misc/pot/genhet.py cfg`); CI fails if the files differ from what it writes.

To measure the largest inner packet each path carries (#34), run `misc/pot/mtu/run.sh <p4lang5|p4lang-pcap|p4lang-dpdk|p4lang-xsk|p4lang-xdp>` from the repository root (with sudo for p4lang-xsk and p4lang-xdp). It prints the result for each size. CI runs it for p4pcap, p4dpdk, p4xsk and p4xdp as a step that does not fail the job. Results: `../evidence/p4dpdk/`.

Evidence is written to `binTmp/`:

- `<test>.pot`: counters and expectations;
- `<test>-<router>-eth<n>.pcap`: captures of the measured phase, started after the counter reset (egress ingress links, the r1-r3 link in the detour, the node without `polka pot`, the bridged link);
- `0rN-log.con`: the router consoles.

CI keeps the `.pot` and `.pcap` files as the `pot-selftest-evidence` artifact for 30 days. tcpdump and Wireshark do not decode 0x88B5; `misc/pot/potdump.py` does, and can extract the PolKA and PoT frames into a smaller file:

```
python3 misc/pot/potdump.py binTmp/mpls-polkapot05-r4-eth1.pcap
python3 misc/pot/potdump.py --write pot-only.pcap binTmp/mpls-polkapot02-r4-eth2.pcap
```

## Changing the tests

`mpls-polkapot01` to `10` are generated by `misc/pot/gentests.py`; edit the generator and regenerate rather than editing the files by hand:

```
python3 misc/pot/gentests.py cfg
```

The routeID and proof in the `mpls-polkapot05` frames come from the freeRtr code (`test pot crc4ever` checks the proof value `9944875d`). If the polynomial setup or the hop input changes, recompute them.
