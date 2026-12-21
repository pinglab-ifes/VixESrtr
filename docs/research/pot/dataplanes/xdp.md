# XDP/eBPF: modification map

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests.

Two shells use XDP, and only one of them is this target:

- `p4xsk` is the shared C engine with AF_XDP sockets: its XDP program only redirects frames to user space, where the engine runs proof of transit. It is validated for CRC4EVER like p4pcap and p4dpdk (`libpcap.md`, `../evidence/p4xsk/`).
- `p4xdp` is the native eBPF dataplane (`p4xdp_kern.c`, its own maps and message handler `p4xdp_msg.h`). CRC4EVER is not implemented there yet; the map below is for it.

Loading either needs `CAP_BPF` in the host's user namespace, so their tests run as root (`sudo misc/pot/netns-tester.sh`), in a network namespace of their own.

- New `case ETHERTYPE_POLKA_POT` next to :944 with `revalidatePacket(bufP + 28 + bodyLen)` before reads; body length checked against the constant per algorithm, so all offsets are compile-time bounded.
- Maps: `potnodes` (port → algorithms), `potshares`, `potkeys`, `potprofs` with `bpf_spin_lock` for replay windows; CRC-32C table as an array map or `const` table.
- Encap: `bpf_xdp_adjust_head` grows by 28 + bodyLen; new route `cmd` value next to 6 (:203).
- SipHash/HalfSipHash as `static __always_inline` with fixed round counts; record verifier instruction counts and kernel versions as evidence.
- Offload: XDP hardware offload (NIC) is not targeted; driver/generic mode only.
