# PoT control plane, dataplane protocol and CLI

Status: approved scope for M1 (decisions D1 to D6, 2026-12-19). Sections marked *proposed* still need maintainer review in their pull requests. CLI shape approved as D5 (ADR-0005).

The Java control plane stays the single source of configuration. Dataplanes get new `pot*` messages in the existing text-line p4lang protocol, gated by new tokens in the existing `capabilities` hello line. Legacy `polka*` messages are not changed.

### Capability discovery

The dataplane appends tokens to its existing `capabilities` line (`p4emu_msg.h:3474`, `p4xdp_user.c:81`, the Tofino and BMv2 forwarders): `pot` (framework present), then one token per profile (`pot-crc4ever-crc32c`, `pot-shamir-m31`, `pot-pathsec-hsip24-t32`, ...), plus `pot-enforce`, `pot-replay`, `pot-verify` (can act as egress). Capacity and widths come in a new hello line, `potlimits <profiles> <shares> <keys>`. Java parses tokens instead of storing the line only as text (`servP4langConn.java:263`).

#### Which dataplanes announce CRC4EVER (verified 2026-12-21)

A dataplane announces `pot`, `pot-v1` and the CRC4EVER tokens only once it has its own conformance and self-test results. Java offloads proof of transit only to a dataplane that announced them; any other dataplane keeps legacy PolKA, and PoT traffic goes through the Java software path.

| Dataplane | Announces CRC4EVER | Gate in the code | Evidence |
| --- | --- | --- | --- |
| p4udp (`p4udp.bin`, shared engine) | yes | `potValidated` "udp" in `p4emu_msg.h` | `../evidence/engine-crc4ever/` |
| p4pcap (`p4emu.bin`, shared engine, libpcap) | yes | `potValidated` "pcap" | `../evidence/p4pcap/` |
| p4dpdk (shared engine, DPDK) | yes | `potValidated` "dpdk" | `../evidence/p4dpdk/` |
| p4xsk (shared engine, AF_XDP sockets) | yes | `potValidated` "xsk" | `../evidence/p4xsk/` |
| p4xdp (native eBPF, `p4xdp_kern.bin`) | yes | the loaded program has the PoT maps (`p4xdp_user.c`) | `../evidence/p4xdp/` |
| p4xdp on kernels before 6.5 (`p4xdp_krno.bin`) | no: answers `fail no-pot` and punts the prefix | no PoT maps in the program | `p4xdpvec` gating check |
| other shared-engine shells (raw, map, urng, ...) | no | not in `potValidated` | — |
| BMv2, Tofino | no | no PoT code | — |

`misc/pot/potmockdp.py` also announces the tokens, but it is the mock dataplane of the Java tests, not a backend.

### New p4lang messages (control plane → dataplane)

| Message | Purpose | Roles |
| --- | --- | --- |
| `potnode_add/mod/del <ifc> <nodeID> <alg-bitmap>` | which PoT algorithms an interface accepts as transit; nodeID reused from `polkapoly` | transit |
| `potshare_add/del <profile> <epoch> <k> <lpc>` | Shamir per-profile transit constants | transit |
| `potkey_add/del <alg> <epoch> <key-hex>` | this node’s PathSec key | transit |
| `potprof_add/mod/del <vrf> <profile> <epoch> <alg> <policy> <routeid> <ref-or-S>` | egress verifier profile | egress |
| `potverkey_add/del <profile> <epoch> <hop> <key-hex>` | PathSec keys the verifier needs | egress |
| `potroute4/6_add/mod/del <op> <prefix> <hop> <nexthop> <vrf> <routeid> <profile> <alg> <epoch> <init-mode> <payload>` | headend encap; replaces `polroute*` for PoT tunnels (as implemented, ADR-0006) | ingress |
| `pot_cnt <vrf> <profile> <pass> <fail> <malformed> <missing> <replay> <unknown>` (dataplane → control plane) | counters, same style as `polka_cnt` | all |

Fail-closed export rule: Java exports a PoT route only when the dataplane advertised that profile’s token. In enforce mode an unsupported route is exported as a drop route (`droproute*` exists) and logged. In monitor mode the route is not offloaded, so traffic punts to Java. A PoT tunnel is never exported as a plain `polroute*`.

Secrets on this channel: p4lang is plain-text TCP, usually loopback or a management link. Key and share messages are never printed by `debug p4lang` and never echoed back. Whether to restrict them to local or encrypted exports is an open decision.

### CLI (to validate against `cfgAll`/`cfgIfc` conventions during M1)

```
pot-profile crc-r1r3
 id 100
 algorithm crc4ever-crc32c
 vrf v1
 path 2.2.2.2 2.2.2.3
 policy enforce
 epoch 1
 exit
interface ethernet1
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 exit
interface tunnel1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.3
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 tunnel pot-profile crc-r1r3
 exit
```

- `pot-profile <name>` (global, new): `id`, `algorithm`, `vrf`, `path` (hops resolved through IGP `segrouIdx` exactly like `clntPolka.workDoer`), `policy off|monitor|enforce`, `epoch`, `sample <n>`, `replay-window <n>`, and per algorithm `share <hop> ...` / `key <hop> <secret>` / `secret`. The same object serves headend, transit (Shamir) and verifier, so one generated config block can go to every node.
- `polka pot <algorithms>` (interface): registers the 0x88B5 handler for transit on that interface. Without it, PoT packets are dropped there.
- `tunnel pot-profile <name>` (tunnel): attaches the profile to the headend. Rejected for `tunnel mode mpolka`.
- The prompt’s `tunnel pot enable` / `tunnel pot algorithm` form is possible too. The profile form is proposed because algorithm, path, keys and policy must match on headend, transit and egress; one named object avoids per-tunnel drift.
- Show: `show polka pot algorithms`, `show polka pot profiles`, `show polka pot counters [profile]`, `show polka pot capabilities` (per p4lang server), `show polka pot routeid <tunnel>` (path, expected per-hop proofs for CRC4EVER, never secrets).
- Common Message API (ADR-0006): `potMsg` encodes and strictly validates the PoT messages, payloads and `potstate` answers (section 6); `potInstall` tracks installation per dataplane connection from `potstate` (section 5: operation numbers, stale, unknown and mismatched answers, timeouts, reconnection, deletion, atomic epoch change). Unit tests: `test pot message`. `servP4langConn` uses them: towards a dataplane that announced `pot-v1` it sends `potport` for exported ports with `polka pot` (only the algorithms announced) and `potprof` for resolved profiles of exported VRFs whose tokens suffice, as `add`, `mod` or `del` against what it sent; it reads `potstate`, `potport_cnt` and `potprof_cnt`; after `no-ack` it waits 30 s before sending again; a new connection discards the whole state. Towards any other dataplane nothing changes. `show polka pot install` lists the entries and the answer counters; `show polka pot enforceability` gives the local egress state of ADR-0007 section 4 (a VRF forwarded by a dataplane depends on its confirmed installation; otherwise the Java dataplane). Headend offload: a PoT tunnel route goes as `potroute4/6` (the `polroute` arguments, then profile, algorithm, epoch, `static` and the initial body) only when the dataplane announced the algorithm and, for enforce, `pot-enforce` (`servP4lang.potCanEncap`); otherwise it is not exported and the Java dataplane keeps the tunnel. It is never exported as `polroute`. `show polka pot install` keeps one entry per potroute prefix: the answer names the profile, not the prefix, so `potInstall` ties it to the prefix by its operation number. The dataplane counters (`potport_cnt`, `potprof_cnt`, every second) appear in `show polka pot install` as `dpport` and `dpprof`. A PoT route is never left to a less specific route, which would forward it as plain IP (ADR-0006 section 4): when it is not offloaded (no capability, tunnel not exported or not resolved) Java exports its prefix as a punt (`myaddr`), so the Java software path keeps the proof; a new `potroute` is preceded by that punt, which it replaces once accepted; after a `fail` or no answer Java punts the prefix again; the engine itself replaces a refused addition or change with a punt and removes the prefix on a refused deletion. `show polka pot install` lists the punted prefixes as `fallback` rows with the reason (`not-offloaded`, `ack-fail <reason>`, `no-ack`). The software path is rate limited by the engine's punt budget, so it is a safe path, not a fast one.
- Clear: `clear polka pot counters` resets the profile counters and the per-interface PoT counters (slice 4 of #12). The self-tests use it to start counting after the IGP has converged.
- Test: `test pot vectors <algorithm>` prints the canonical golden vectors.
- Debug: `debug polka pot` logs verdicts and reasons, never keys, shares, S or full tags.
- Secrets in running config use freeRtr’s existing password-encryption mechanism (exact class to be confirmed in M1) and are masked in every `show`.

### Lifecycle

- **Activation order**: verifier, then transit, then headend. The headend only starts tagging when its own dataplane advertises the profile.
- **Rotation**: install epoch e+1 at transit and verifier; the verifier accepts e and e+1; the headend switches; then e is removed.
- **Path migration** (paper Fig. 18): install the new profile at the verifier, then change the headend’s profile or route. The verifier keeps both until the old one drains.
- **Rollback**: re-point the headend to the previous epoch or profile; nothing is deleted until the operator removes it.

Minimum control plane per milestone: CRC4EVER needs the profile, `polka pot`, `tunnel pot-profile`, show counters and capability gating in M2/M3. Shamir adds shares in M4. PathSec adds keys and replay windows in M5. M6 finishes the rest.
