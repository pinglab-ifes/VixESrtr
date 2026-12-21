# libpcap (shared p4emu engine): modification map

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests.

| File | Change |
| --- | --- |
| `p4emu_hdr.h` | `ETHERTYPE_POLKA_POT` 0x88B5; stats counters |
| `p4emu_tab.h` | tables: `potNode` (port → accepted algorithms), `potShare`, `potKey`, `potProf` (vrf, profile → verifier state, replay window); CRC-32C table init |
| `p4emu_fwd.h` near :2313 | new `case ETHERTYPE_POLKA_POT`: same TTL and CRC16 decode as PolKA, then the update or verify; encap as route command 12 next to 9/10 (:1059) |
| `p4emu_msg.h` (:425-456, :3248-3283, :3474) | parse `pot*` messages, `pot_cnt` reporting, capability tokens; SipHash/HalfSipHash in a new `p4emu_pot.h` (portable C, no dependency); HMAC via libcrypto only under `#ifndef HAVE_NOCRYPTO` |
| `p4emu_fwd.h` PPP mapping (:222-258) | no PPP mapping for 0x88B5 in v1 |
| `p4fuzzer.c`, `p4bench*` | fuzz cases for truncated PoT headers; bench files `p4bench_pot_*.txt` |

libpcap-specific: none in the I/O library (`p4pcap.c`). Diagnostics use existing capture paths plus `debug polka pot` on the Java side.

## Implementation status (CRC4EVER, #14)

The shared engine implements CRC4EVER (`0x01` and `0x02`) for every shell linked with it; what a shell announces is a separate, per-shell decision (ADR-0006 section 3, table `potValidated` in `p4emu_msg.h`).

| Part | Where |
| --- | --- |
| tables `potPort` (port → accepted algorithms, counters), `potProf` (vrf, profile → expected routeID and proof, policy, counters), `potProt` (vrf, routeID → protected, for stripped headers); CRC-32C | `p4emu_tab.h` |
| `potport`, `potprof`, `potroute4/6` with `potstate` answers; `potport_cnt`, `potprof_cnt` every second; tokens only for validated shells | `p4emu_msg.h` |
| `case ETHERTYPE_POLKA_POT`: transit (proof update, TTL, next hop) and egress (verify, then the inner packet), in the order of the Java reference; headend encapsulation as route command 12; plain PolKA ending on a protected routeID counted as missing and dropped in enforce | `p4emu_fwd.h` |
| conformance runner over the golden vectors | `p4potvec.c` |

| Shell | Status |
| --- | --- |
| p4udp | validated: golden vectors (62, 2 MPLS headends skipped), `p4lang-polkapot01` (headend), `p4lang-polkapot02` (transit, egress, negatives) |
| p4pcap (`p4emu.bin`) | validated: the same engine and golden vectors, `p4lang-rout180`..`185` and `p4lang-polkapot01`..`03` over veth pairs (`misc/pot/p4veth.sh`, `cfg/p4lang-pcap.ini`); evidence in `../evidence/p4pcap/` |
| p4dpdk | validated: the same engine and golden vectors, `p4lang-rout180`..`185` and `p4lang-polkapot01`..`03` over DPDK's AF_PACKET driver on veth pairs (`cfg/p4lang-dpdk.ini`), with and without hugepages; the headend refuses to write before the mbuf headroom (`headMin`); evidence in `../evidence/p4dpdk/` |
| p4xsk (AF_XDP) | validated: the same engine and golden vectors, `p4lang-rout180`..`185` and `p4lang-polkapot01`..`03` over AF_XDP sockets in native XDP mode on veth pairs (`cfg/p4lang-xsk.ini`), run as root; transmitted frames are bounded to one umem frame; the PoT headend sends frames up to 4 bytes over the link MTU (#34); evidence in `../evidence/p4xsk/`. This is not the eBPF dataplane, see `xdp.md` |
| other shells | not announced |

libpcap-specific: none in the I/O library (`p4pcap.c`).

