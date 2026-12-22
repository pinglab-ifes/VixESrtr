# PoT experimental evidence

This directory keeps the raw results behind every validation claim of the PoT initiative, for review and for later publications. Each subdirectory has its own README with what was run, how, on which commit, and what the results show.

## Rules for this directory

- **Never rewritten.** A result that turns out to be wrong stays, and a later README entry explains it. Phase 1 of ADR-0008 keeps the tests that asserted the bypass, next to the phase 2 runs that close it.
- **Complete runs are archived whole.** A pass of the test VM goes into `runN.tar.xz` with every capture, log and counter snapshot, plus a `SHA256SUMS` over its files. The text results sit next to it, unpacked, so a reader can check them without unpacking.
- **Reproducible.** Every pass records its commit, its clean tree and its toolchain versions in `env.txt`. Every directory names the script that produced it.
- **No secrets.** CRC4EVER has no secret material. Later algorithms (Shamir, PathSec) must mask keys before anything is stored here.

## Index

| Directory | What it shows | Recorded at | Pull request |
| --- | --- | --- | --- |
| [slice4/](slice4/README.md) | CRC4EVER in the Java dataplane, self-tests with captures | see README | #33, #35, #36 |
| [engine-crc4ever/](engine-crc4ever/README.md) | CRC4EVER in the shared p4emu engine, over UDP | see README | #45 |
| [p4pcap/](p4pcap/README.md) | the p4pcap shell | see README | #46 |
| [p4dpdk/](p4dpdk/README.md) | the p4dpdk shell | see README | #47 |
| [p4xsk/](p4xsk/README.md) | the p4xsk shell (AF_XDP) | see README | #49 |
| [p4xdp/](p4xdp/README.md) | the p4xdp eBPF program | see README | #50 |
| [tc-het/](tc-het/README.md) | TC-HET: Java, p4pcap, p4dpdk, p4xsk and p4xdp in one chain, every role on every backend | 122c0217c7 | #53 |
| [adr-0008-phase1/](adr-0008-phase1/README.md) | labelled traffic past a PoT headend, reproduced (the original failing evidence) | c82402e982 | #57 |
| [adr-0008-phase2/](adr-0008-phase2/README.md) | segment routing labels steered into the PoT route; compatibility and regression runs | 7fea6da6b2 | #58 |

## Archives

| Archive | SHA-256 |
| --- | --- |
| `tc-het/run1.tar.xz` | `b9af50cc933159e4f72c592e64a56888f77f1d2fbbf0a8d1e3bd003253500fb5` |
| `tc-het/run2.tar.xz` | `d941e1561f5c38a312d00fd7f603304edd9daa3c0a7e1ead22993d26bff1dd61` |
| `adr-0008-phase1/run1.tar.xz` | `ab16b76ee51403fc214d0a68294ee340f7c988beed7d6ee822ca11e0314de96c` |
| `adr-0008-phase1/run2.tar.xz` | `86193ab6238874c8dfcd9b58a5baabd2615185a356b3465ab2adf66b9d2ffca9` |
| `adr-0008-phase2/run1.tar.xz` | `3921c045fed220f56e78a14e99a9d5dc96361c179cd30d947fbb9fd1df6b825e` |
| `adr-0008-phase2/run2.tar.xz` | `b79eceb2c612f03dc039832a20588de38331da7e0aad9010171a4be864d4595b` |
| `adr-0008-phase2/unpriv.tar.xz` | `337ba969a8cd4f62434629f99de53d3e4b1c3e0b61bfe78e82cc63b93a326fb3` |

## For a publication

- **Cite a commit, not a branch.** `integration/pot` moves; the commit of each pass is in its `env.txt`.
- **State the scope.** These runs show functional behaviour on a test VM with veth links and no NIC. They are not performance results (M8). CRC4EVER detects misconfiguration and accidental deviation, not deliberate forgery ([crc4ever-limitations.md](../crc4ever-limitations.md)). Label steering covers segment routing only, and the remaining bypasses are listed in [security-model.md](../security-model.md).
- **Long-term copy (proposed, not done).** A Git repository is not an archive. Two options, both for the maintainers to decide:
  - an annotated tag on the `integration/pot` merge commit of each validated phase;
  - a deposit of the archives with a DOI (for example Zenodo) when a paper is submitted.
