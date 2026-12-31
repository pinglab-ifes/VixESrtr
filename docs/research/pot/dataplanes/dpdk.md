# DPDK: modification map

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests.

- **Headroom** (done for CRC4EVER, #14): the engine sees a buffer that starts `preBuff` (512) bytes before the packet, but only `RTE_PKTMBUF_HEADROOM` (128) of them belong to the mbuf. p4dpdk sets `headMin = preBuff - RTE_PKTMBUF_HEADROOM` (384), and the PoT headend drops a packet rather than write before it. A CRC4EVER headend needs at most 50 bytes (PolKA + PoT + Ethernet + VLAN), so normal traffic stays well inside. `p4potvec` checks the boundary. Other upstream encapsulations still rely on `minBuff` only. Evidence: `../evidence/p4dpdk/`.
- **MTU** (#34): the headend adds 32 bytes and nothing checks the egress MTU. Over AF_PACKET the kernel drops larger frames at transmit, with no ICMP: inner packets up to 1468 bytes pass on a 1500-byte link, and 1480 for legacy PolKA.
- **Multicore**: transit and Shamir tables are read-mostly. Use the same table update discipline the engine uses today (verify which, in M3). Replay windows are per-profile mutable state: steer each profile to one core, or take a per-profile lock, and measure both.
- **Batching**: no algorithm change. Measure Mpps at 64, 512 and 1500 bytes per profile.
- **HW CRC**: optional `rte_hash_crc` (CRC-32C) acceleration; the table implementation stays as reference.
