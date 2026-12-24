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
| [adr-0009-phase1/](adr-0009-phase1/README.md) | protected prefixes left to a covering route, reproduced: PoT tunnel down (Java, p4udp, BMv2 end to end), ownership of a key (p4udp, BMv2), controller loss (BMv2); the reconnection not reproduced on p4udp | de3dd976a2 | (in progress) |
| [bmv2/](bmv2/README.md) | CRC4EVER on BMv2 (#61): B1 CRC-32C on `crc32_custom`; B2 `router.p4` and `forwarder.py --pot`, golden vectors and stale state; B3 end to end with Java in Containerlab, with resilience and the comparison without `--pot`; B4 BMv2 in TC-HET; the idle timeout of #66 | 493525b0dc (B3, B4), b9fcfcedaf and a74d679872 (#66) | #64, #66 |
| [tofino/](tofino/README.md) | CRC4EVER on Tofino (#17): T1, the program compiled for Tofino 1 and 2 with every profile, stages and resources against the baseline; T2, the controller and `tofino-model` tests of the Tofino 1 and Tofino 2 profiles (functional); TC-HET, Tofino 2 with pcap, dpdk, BMv2 and Java (polkahet26-31) | 2f6463f88c (T1), 8111023eae (T2), 9c977e9a1b (TC-HET), a28bf1f8cb (tokens) | (in progress) |

## Archives

| Archive | SHA-256 |
| --- | --- |
| `tc-het/run1.tar.xz` | `b9af50cc933159e4f72c592e64a56888f77f1d2fbbf0a8d1e3bd003253500fb5` |
| `tc-het/run2.tar.xz` | `d941e1561f5c38a312d00fd7f603304edd9daa3c0a7e1ead22993d26bff1dd61` |
| `bmv2/b3/run1.tar.xz` | `8550812e283b6a0b323500dbdedcc6728df96e0058cd2cd740d27f9324d060ba` |
| `bmv2/b3/run2.tar.xz` | `0231d3c3f3cbed5537e4ef1d58047520303fede28668b1b927b9c3405d4364c9` |
| `bmv2/b3/nopot-control.tar.xz` | `ac23aaddd4e251ad2172f4b284e478ad0d125ea03c3bacdfd38677a1b104885d` |
| `bmv2/b4/run1.tar.xz` | `86845a132fa5b6be6735f33b198410ef68dc196488ab39169be5a0e637c2838b` |
| `bmv2/b4/run2.tar.xz` | `619a9f38df04197026c0e631d4de9ece24bc441d9293b41fc93c57aa28c8abb1` |
| `tofino/t1.tar.xz` | `3c61f9314cfe0e35d36e38156719a68351c22a864802d1da2f83da6e59160634` |
| `tofino/t2/logs.tar.xz` | `bb651b381c25324ef904d96117d120bdf4f269895f9d4fe81c2483768ac8c180` |
| `tofino/het/run1.tar.xz` | `210a0bb259edadef29db3c129d432e1d3a560439e86a067d8e22bf20fac3c4af` |
| `tofino/het/run2.tar.xz` | `304c67bd03a95ffbcbb1335f625f6eaadf4f4ef95039ba2849b11a3c4100c5c6` |
| `tofino/tokens/het/run1.tar.xz` | `dd45a90071f9f41f7ba9726e999b08491d99c84c7c5b96593687f9649f98974c` |
| `bmv2/idle/e2e.tar.xz` | `d28d757df557e1a739182da568f8ee36208d58c97b830286da79c33d4a75645a` |
| `bmv2/idle-v2/e2e.tar.xz` | `273a0d24537af22c67b9870e447064675ee080bd06b7bb9fe65233b21df9d7c8` |
| `adr-0008-phase1/run1.tar.xz` | `ab16b76ee51403fc214d0a68294ee340f7c988beed7d6ee822ca11e0314de96c` |
| `adr-0008-phase1/run2.tar.xz` | `86193ab6238874c8dfcd9b58a5baabd2615185a356b3465ab2adf66b9d2ffca9` |
| `adr-0008-phase2/run1.tar.xz` | `3921c045fed220f56e78a14e99a9d5dc96361c179cd30d947fbb9fd1df6b825e` |
| `adr-0008-phase2/run2.tar.xz` | `b79eceb2c612f03dc039832a20588de38331da7e0aad9010171a4be864d4595b` |
| `adr-0008-phase2/unpriv.tar.xz` | `337ba969a8cd4f62434629f99de53d3e4b1c3e0b61bfe78e82cc63b93a326fb3` |
| `adr-0009-phase1/run1.tar.xz` | `bf0baac460294ceb5d7f5cc963783978b662232528fe2c81d73fe26f605ebda8` |
| `adr-0009-phase1/run2.tar.xz` | `284f93314c18d9b3d09e94be2228c9c4eea609ccacfc8a1035f60a8900235e1d` |

## For a publication

- **Cite a commit, not a branch.** `integration/pot` moves; the commit of each pass is in its `env.txt`.
- **State the scope.** These runs show functional behaviour on a test VM with veth links and no NIC. They are not performance results (M8). CRC4EVER detects misconfiguration and accidental deviation, not deliberate forgery ([crc4ever-limitations.md](../crc4ever-limitations.md)). Label steering covers segment routing only, and the remaining bypasses are listed in [security-model.md](../security-model.md).
- **Cite a tag for a milestone.** Each validated milestone has an annotated tag on its `integration/pot` merge commit (see below). The tag message records the pull requests, the validated commit, the evidence directory and the archive SHA-256 values, so it survives branch deletion.
- **Long-term copy (proposed, not done).** A Git repository is not an archive. A deposit of the archives with a DOI (for example Zenodo) when a paper is submitted is for the maintainers to decide.

## Milestone tags

Created on 2026-12-22, when the merged feature and docs branches were deleted. Every tag points at the merge commit of the milestone in `integration/pot`. "Validated at" is the commit that the evidence was recorded on; where the evidence README names only a branch and its base, the base is given.

| Tag | Target (merge) | Pull requests | Validated at | Evidence |
| --- | --- | --- | --- | --- |
| `pot/java-crc4ever` | 135d73b56a | #33, #35, #36 | `feature/pot-selftests` on 113f96a943 | [slice4/](slice4/README.md) |
| `pot/engine-crc4ever` | d5338db7fc | #45 | `feature/pot-engine-crc4ever` on 8142e08085 | [engine-crc4ever/](engine-crc4ever/README.md) |
| `pot/p4pcap` | eecfd404ff | #46 | `feature/pot-p4pcap-validation` on d5338db7fc | [p4pcap/](p4pcap/README.md) |
| `pot/p4dpdk` | 7c5f9e7315 | #47 | 00c4a2310d | [p4dpdk/](p4dpdk/README.md) |
| `pot/p4xsk` | 06d89a16f8 | #49 | e983d354f0 | [p4xsk/](p4xsk/README.md) |
| `pot/p4xdp` | 692956e8e8 | #50 | 7a174bd2fc | [p4xdp/](p4xdp/README.md) |
| `pot/tc-het` | b0e90beb11 | #53 | 122c0217c7 | [tc-het/](tc-het/README.md) |
| `pot/adr0008-phase1` | 305a0245a4 | #57 | c82402e982 (the bypass reproduced, not a fix) | [adr-0008-phase1/](adr-0008-phase1/README.md) |
| `pot/adr0008-phase2` | 5ae3595d1c | #58 | 7fea6da6b2 | [adr-0008-phase2/](adr-0008-phase2/README.md) |

Every archive hash above was checked against the file at the tagged commit before the tags were pushed. To list them: `git tag -l 'pot/*' -n20`.

The deleted branches, all fully contained in `integration/pot` (0 unique commits), with their last commit: `docs/adr-0008-pot-label-steering` b3ad54fa0c (#55), `docs/pot-roadmap-m3` b1435a619d (#52), `docs/pot-roadmap-tc-het` 154ec01465 (#54), `docs/pot-post-adr0008-phase2` f0fc5d052d (#59), `feature/pot-engine-crc4ever` 3578757381 (#45), `feature/pot-p4pcap-validation` 1afccf8595 (#46), `feature/pot-dpdk-validation` 3d36324c46 (#47), `feature/pot-xsk-validation` bee145eb2b (#49), `feature/pot-xdp-crc4ever` f357043c94 (#50), `feature/pot-tc-het` 35896aab0b (#53), `feature/pot-adr0008-phase1` 1f7931ca43 (#57), `feature/pot-adr0008-phase2` 059ae9adca (#58), `tools/pot-wireshark` 4dc8c8bfa3 (#44).
