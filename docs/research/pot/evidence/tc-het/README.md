# TC-HET evidence: Java, p4pcap, p4dpdk, p4xsk and p4xdp in one PolKA chain

What the tests are and why they are built this way: [../../tc-het-proposal.md](../../tc-het-proposal.md). Tracked in #51, implemented in PR #53.

## Contents

| File | What |
| --- | --- |
| `pass.sh` | the VM pass: every `p4lang-polkahet*` test, one tester run each, with sudo, every dataplane port captured; then `pot-expect.py`, `pothop.py` and a SHA-256 manifest |
| `run1/`, `run2/` | the two VM passes (added after they run) |

Each `run<n>/` holds:

- `env.txt`: commit, kernel, DPDK, libbpf, libxdp, tcpdump and Java versions, hugepages, BPF sysctl.
- Per test, in `p4lang-polkahetNN/`:
  - `tester.log` and `result.txt`;
  - `p4lang-polkahetNN.pot`: the counters, with the `@pre` snapshot;
  - the Java end captures `-r1-eth1.pcap` and `-r10-eth1.pcap`;
  - `<backend>-port<N>-tx.pcap` and `-rx.pcap` for every dataplane port. Port 0 is the cpu port, port 1 faces the node before, port 2 the next.
- `pot-expect.txt`: every counter check.
- `pothop.txt` and `hops.csv`: every hop of every planned path, with RouteID, TTL, proof, expected proof, frames and captures. Also the injected frames with the verdict expected at the egress, and the measured-phase checks (no plain IP or MPLS across a protected region, no punt, no software PoT).
- `SHA256SUMS`: every file above.

## Reproduce

On the testbed VM, with the tree built (`src/d.sh`, `cj.sh`, `cp.sh`; `misc/forward/c.sh`; `misc/iface/c.sh`), DPDK hugepages set and tcpdump installed:

```
sudo docs/research/pot/evidence/tc-het/pass.sh 1
sudo docs/research/pot/evidence/tc-het/pass.sh 2
```

The results land in `/home/vixesrtr/pot-work/het/run<n>`, or in `$HET_OUT/run<n>`. To check a pass again from its files alone:

```
python3 .github/scripts/pot-expect.py --pot run1/*/*.pot
python3 misc/pot/pothop.py run1/p4lang-polkahet*
(cd run1 && sha256sum -c SHA256SUMS)
```

CI runs the same steps in job `selftest-heterogeneous`. It keeps the same files as the `pot-heterogeneous-evidence` artifact for 30 days.

## Results

*Pending: the two VM passes.*
