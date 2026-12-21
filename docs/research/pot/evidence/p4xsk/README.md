# Evidence: CRC4EVER on the p4xsk shell (AF_XDP, #14, #34)

Collected on the remote Linux test VM on 2026-12-21:
- Ubuntu 26.04.1, kernel 7.0, JDK 25.
- libxdp 1.6.2 and libbpf 1.6.3.
- Commit `e983d354f0` of `feature/pot-xsk-validation`, on top of `integration/pot` `7c5f9e7315`.

The shell is `binTmp/p4xsk.bin`: AF_XDP sockets linked with the shared p4full engine, the same engine as p4udp, p4pcap and p4dpdk. It announces CRC4EVER because `xsk` is in `potValidated`.

This is **not** the native eBPF dataplane `p4xdp`. Here the XDP program only redirects frames to the AF_XDP sockets, and proof of transit runs in the user-space engine. CRC4EVER in eBPF is separate work.

How it runs:
- `cfg/p4lang-xsk.ini` starts `misc/pot/p4veth.sh xsk`. Each dataplane port is a veth pair: one end is bridged to the tester's UDP link by `pcapInt.bin`, and p4xsk opens the other with an AF_XDP socket in native (driver) XDP mode.
- Loading an XDP program needs `CAP_BPF` in the host's user namespace, which the VM refuses to unprivileged users (`kernel.unprivileged_bpf_disabled=2`). Each pass was therefore run by the maintainer with `sudo`.
- `misc/pot/netns-tester.sh`, run as root, makes only a network namespace, so no host interface is touched. Afterwards it gives the files it created as root in the repository back to the sudo user. No root-owned files were left.

Files:
- `run1.txt`, `run2.txt`: one complete pass each. They list the environment, the tester results, the counter checks, the conformance runner and the MTU probe.
- `<test>.pot`: counters and expectations from run 1.
- `p4lang-polkapot02-r3-eth1.pcap`, `p4lang-polkapot02-r4-eth1.pcap`: the PolKA and PoT frames of run 1, reduced with `misc/pot/potdump.py --write`. `potdump.txt` decodes them.
- `startup.txt`: from run 2, a separate start of `p4xsk.bin` on two veths, with a dummy controller that records what it receives. It also shows how the XDP program is attached.

## Results

| Suite | Run 1 | Run 2 |
| --- | --- | --- |
| `p4potvec` (golden vectors, fallback, headroom) | 62 vectors, 0 failed, 2 skipped; fallback ok; headroom ok | the same |
| `p4lang-rout180`..`185` (legacy PolKA and mPolKA) | 6 cases, 0 failed, 0 retries | 6 cases, 0 failed, 0 retries |
| `p4lang-polkapot01`..`03` | 3 cases, 0 failed, 0 retries | 3 cases, 0 failed, 0 retries |
| counter checks (`pot-expect.py`) | 29, 64, 34, 0 failed | 29, 64, 34, 0 failed |
| MTU probe (`misc/pot/mtu/run.sh p4lang-xsk`) | see below | identical |

CI (job `PolKA dataplane self-tests (p4xsk)` on PR #49) gave the same results.

### The dataplane does the work, not a software fallback

- **`startup.txt`:** the controller received `platform p4emu/xsk` and the tokens `pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb`. Both veths show the XDP program attached in native mode (`xdp`, through libxdp's `xdp_dispatcher`); generic mode would show `xdpgeneric`.
- **polkapot02:** r1's Java PoT counters stay at zero over the measured phase (egress profiles `e1` and `e9`, transit on `sdn1`). Over the same phase the dataplane counted:
  - transit 15 on port 1;
  - profile 111: pass 2580 and missing 10;
  - profile 113: route-mismatch 10.
- **polkapot03:** the PoT prefixes that are not offloaded are punted (`fallback` `not-offloaded`), not forwarded by the covering route.
- **Captures:** r4 receives profile 201 with proof `9fa5b45b`, its expected value for path (r1, r4), after the AF_XDP transit. This is the same value as over p4pcap and p4dpdk.

### Bound on transmitted frames

`sendPack` copied a frame into one 4096-byte umem frame without checking its length. A frame grown by encapsulation past 4096 bytes would have overwritten the next frame, or run past the umem for the last one. It now drops such a frame. On these 1500-byte links frames stay far below the bound, so the tests do not reach it. The receive side was already bounded: a 4096-byte frame into the engine's 69632-byte buffer.

### MTU (#34)

Sizes are those of the inner IP packet (the `size` of the ping). Each size was sent 5 times.

| Path | Size | Result |
| --- | --- | --- |
| PoT headend r4 → 2.2.2.203 and 4321::203 | 1468, 1469, 1472 | 100% |
| | 1473 | 0% |
| legacy PolKA r5 → 2.2.2.206 and 4321::206 | 1480 | 100% |
| | 1481, 1484, 1485 | 0% |

This differs from p4pcap and p4dpdk, where the PoT headend stops at 1468, the most a 1500-byte link carries after 32 bytes of PolKA and PoT.

Over AF_XDP the headend sends frames up to 4 bytes larger than the link MTU. The likely cause, not yet confirmed from the kernel sources:
- AF_XDP's transmit path does not check the MTU, and p4xsk's `setMtu` does nothing;
- a veth accepts frames up to MTU + 14 + 4, the 4 extra bytes being an allowance for a VLAN tag;
- AF_PACKET, used by p4pcap and p4dpdk, refuses anything above MTU + 14.

The cutoff at 1473 matches this: 1472 + 32 = 1504 bytes. A real NIC or the next router may drop such frames.

The legacy probe's reply comes back through a Java router (r6), which is the likely 1480 limit. So that row does not isolate the dataplane.

For #34: above the limit, packets are not only dropped silently. On AF_XDP some of them are sent oversized.

## Reproduce

CI, job `PolKA dataplane self-tests (p4xsk)` of `.github/workflows/vixesrtr-ci.yml`: run 50783721882 (code at `e983d354f0`) and the final run of PR #49.

On a Linux host with clang, libbpf and libxdp, from the repository root:

```
(cd src && ./d.sh && ./cj.sh && ./cp.sh) && (cd misc/forward && ./c.sh) && (cd misc/iface && ./c.sh)
cd src
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-rout18 other p4lang-xsk.ini discard 'p4lang-rout18[6-9]\.tst' retry 3 < <(sleep 86400)
sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xsk.ini retry 3 < <(sleep 86400)
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst
cd .. && sudo env "PATH=$PATH" misc/pot/mtu/run.sh p4lang-xsk
```

The VM passes used `pass.sh` and `startup-check.sh`, kept here with the VM's paths. On the VM they were `~/pot-work/xsk/run.sh` and `smoke.sh`, and each pass was started with `sudo ~/pot-work/xsk/run.sh <n>`.
