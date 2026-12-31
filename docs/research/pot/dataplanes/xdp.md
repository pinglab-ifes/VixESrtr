# XDP/eBPF dataplanes

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests.

Two shells use XDP, and only one of them is this target:

- `p4xsk` is the shared C engine with AF_XDP sockets: its XDP program only redirects frames to user space, where the engine runs proof of transit. It is validated for CRC4EVER like p4pcap and p4dpdk (`libpcap.md`, `../evidence/p4xsk/`).
- `p4xdp` is the native eBPF dataplane (`p4xdp_kern.c`, its own maps and message handler `p4xdp_msg.h`). CRC4EVER is implemented and validated there (#14, `../evidence/p4xdp/`); see below.

Loading either needs `CAP_BPF` in the host's user namespace, so their tests run as root (`sudo misc/pot/netns-tester.sh`), in a network namespace of their own.

## Implementation status (CRC4EVER, #14)

| Part | Where |
| --- | --- |
| maps `potports` (port → accepted algorithms, counters), `potprofs` (vrf, profile → expected routeID and proof, policy, counters), `potprots` (vrf, routeID → protected, for stripped headers) | `p4xdp_kern.c`, `p4xdp_tab.h` |
| receive (0x88B5): checks, transit (CRC-32C from a constant table), egress in enforce or monitor, in `potReceive()`, a global function the verifier checks once | `p4xdp_kern.c` |
| headend: route command 11, `bpf_xdp_adjust_head` grows the frame by 32 bytes; plain PolKA ending on a protected routeID counted as missing, dropped in enforce | `p4xdp_kern.c` |
| `potport`, `potprof`, `potroute4/6` with `potstate` answers; a rejected potroute punts its prefix; `potport_cnt`, `potprof_cnt` every second | `p4xdp_msg.h` |
| PoT tokens only when the loaded program has the PoT maps: `p4xdp_krno.bin` (kernels before 6.5) has none and answers `fail no-pot` | `p4xdp_user.c` |
| conformance: the golden vectors through the verified program with `BPF_PROG_TEST_RUN` | `p4xdpvec.c` |

Verifier budget on kernel 7.0 (instructions processed, limit 1000000): upstream 459114, with proof of transit 630203. CI keeps the count for every change (`verifier.txt`). Anything added later must be measured the same way: the router's loop has six rounds, and the verifier walks every path of each.

MTU (#34): an XDP redirect does not check the MTU, so the headend sends frames up to 4 bytes over the link MTU, as p4xsk does.

## Original modification map

- New `case ETHERTYPE_POLKA_POT` next to :944 with `revalidatePacket(bufP + 28 + bodyLen)` before reads; body length checked against the constant per algorithm, so all offsets are compile-time bounded.
- Maps: `potnodes` (port → algorithms), `potshares`, `potkeys`, `potprofs` with `bpf_spin_lock` for replay windows; CRC-32C table as an array map or `const` table.
- Encap: `bpf_xdp_adjust_head` grows by 28 + bodyLen; new route `cmd` value next to 6 (:203).
- SipHash/HalfSipHash as `static __always_inline` with fixed round counts; record verifier instruction counts and kernel versions as evidence.
- Offload: XDP hardware offload (NIC) is not targeted; driver/generic mode only.
