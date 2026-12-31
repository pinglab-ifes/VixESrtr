# Evidence: CRC4EVER on the p4dpdk shell (#14, #34)

Collected on the remote Linux test VM on 2026-12-21:
- Ubuntu 26.04.1, kernel 7.0, 16 cores, 7 GiB RAM, JDK 25.
- DPDK 25.11.3 from the Ubuntu packages (`dpdk-dev`, `librte-net-af-packet26`).
- 394 free 2 MiB hugepages.
- Commit `00c4a2310d` of `feature/pot-dpdk-validation`, on top of `integration/pot` `eecfd404ff`.

The shell is `binTmp/p4dpdk.bin`: the DPDK I/O linked with the shared p4full engine. It announces CRC4EVER because `dpdk` is in `potValidated`.

How it runs:
- `cfg/p4lang-dpdk.ini` starts `misc/pot/p4veth.sh dpdk`, inside the user and network namespace of `misc/pot/netns-tester.sh`.
- Each dataplane port is a veth pair. One end is bridged to the tester's UDP link by `pcapInt.bin`. The other end is opened by DPDK's AF_PACKET driver (`--vdev=net_af_packet<n>,iface=...`).
- The EAL runs with `--no-pci --in-memory --no-telemetry --iova-mode=va`. No NIC is bound, unbound or touched, and nothing outside the namespace changes; the VM's management interface is not involved.
- Hugepages are used when at least 256 are free, otherwise `--no-huge -m 512`. The VM runs used hugepages. The CI job (no hugepages on the runner) covers `--no-huge`.

Files:
- `run1.txt`, `run2.txt`: one complete pass each. They list the environment, the tester results, the counter checks, the conformance runner and the MTU probe.
- `<test>.pot`: counters and expectations from run 1.
- `p4lang-polkapot02-r3-eth1.pcap`, `p4lang-polkapot02-r4-eth1.pcap`: the PolKA and PoT frames of run 1, reduced with `misc/pot/potdump.py --write`. `potdump.txt` decodes them.
- `startup.txt`: a separate start of `p4dpdk.bin` in a throwaway namespace (two veths, a dummy controller socket). It shows the EAL, the ports, the headroom line and the free hugepages while it runs.

## Results

| Suite | Run 1 | Run 2 |
| --- | --- | --- |
| `p4potvec` (golden vectors, fallback, headroom) | 62 vectors, 0 failed, 2 skipped; fallback ok; headroom ok | the same |
| `p4lang-rout180`..`185` (legacy PolKA and mPolKA) | 6 cases, 0 failed, 0 retries | 6 cases, 0 failed, 0 retries |
| `p4lang-polkapot01`..`03` | 3 cases, 0 failed, 0 retries | 3 cases, 0 failed, 0 retries |
| counter checks (`pot-expect.py`) | 29, 64, 34, 0 failed | 29, 64, 34, 0 failed |
| MTU probe (`misc/pot/mtu/run.sh p4lang-dpdk`) | see below | identical |

CI (job `PolKA dataplane self-tests (p4dpdk)` on PR #47, without hugepages) gave the same results.

### The dataplane does the work, not a software fallback

- **Platform:** the tester log shows the dataplane announcing its features with `dpdk` as platform.
- **polkapot01:** both potroutes are `installed`, and r3 verifies the proofs.
- **polkapot02:** r1 clears its Java PoT counters before the measured phase, and the test then requires them to stay at zero:
  - egress profiles `e1` and `e9`: pass, fail and every error counter are 0;
  - port `sdn1`: transit is 0.

  Over the same phase, the DPDK dataplane counters report:
  - transit 15 on port 1 (10 pings plus 5 full-size ones);
  - profile 111: pass 2577 and missing 10;
  - profile 113: route-mismatch 10.

  So the PoT verdicts in that test come from the dataplane.
- **polkapot03:** the PoT prefixes that are not offloaded are punted (`fallback` `not-offloaded`). They are not forwarded by the covering route.
- **Captures:** r4 receives profile 201 with proof `9fa5b45b`, its expected value for path (r1, r4), after the DPDK transit. This is the same value as over p4pcap.

### mbuf headroom

`startup.txt`:

```
dpdk version: DPDK 25.11.3
mbuf headroom is 128, frames may start at offset 384...
there will be 8191 mbufs, each 2048 bytes, 250 cached...
devinfo: pmd=net_af_packet, mtu=46..65535, bufs=0, pktl=1518, ...
HugePages_Free:      138      (394 before the start, 394 after it)
```

- **The gap:** `mbuf2mybuf` gives the engine a buffer that starts `preBuff` (512) bytes before the packet. Only `RTE_PKTMBUF_HEADROOM` (128) of those bytes belong to the mbuf.
- **The engine's own bound** (`minBuff`, 128) would let a frame start 384 bytes too early, inside the `rte_mbuf` header in front of it.
- **The fix:** p4dpdk now sets `headMin = preBuff - RTE_PKTMBUF_HEADROOM` (384). The CRC4EVER headend drops a packet rather than write before it.
- **How it is checked:** `p4potvec` tests the boundary with `headMin` 384 (encapsulates), 476 (encapsulates) and 477 (drops). The headend needs at most 32 + 14 + 4 bytes, so normal traffic never reaches the bound.
- **Not changed:** other upstream encapsulations still rely only on `minBuff`. This is noted, not changed.

### MTU (#34)

Sizes are those of the inner IP packet (the `size` of the ping). Each size was sent 5 times.

| Path | Size | Result |
| --- | --- | --- |
| PoT headend r4 → 2.2.2.203 and 4321::203 | 1468 | 100% |
| | 1469, 1472, 1473 | 0% |
| legacy PolKA r5 → 2.2.2.206 and 4321::206 | 1480 | 100% |
| | 1481, 1484, 1485 | 0% |

These are the limits of a 1500-byte link:
- PolKA (20 bytes) plus PoT (12 bytes) leaves 1468 for the inner packet.
- PolKA alone leaves 1480.

Larger packets are dropped where the dataplane transmits: the kernel refuses frames above the veth MTU. Nothing sends an ICMP error back.

The results are the same over p4pcap. Over p4udp nothing is enforced, because the tester's UDP links carry any size. Neither the engine nor the Java side checks the egress MTU for this encapsulation; that is the open part of #34.
