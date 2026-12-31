# Proof of Transit for Wireshark

Open [the r4 capture](captures/mpls-polkapot07-r4-eth1.pcap), filter on `pot`
and expand **Proof of Transit (PoT)** in Packet Details. Select a field to
highlight its original bytes. In frame 1 the proof occupies Ethernet frame
bytes 42–45 and IPv4 starts at 46. Info retains the ICMP summary and adds
the profile, algorithm and PolKA TTL.

**Decoding does not verify a path.** The filter `pot` includes rejected headers.
`pot.body` means the header passed the structural checks below. Neither
indicates that the route, epoch, profile or proof agrees with egress policy.
The plugin reads no keys and performs no verification. CRC4EVER is a CRC
accumulator with [security limitations](../../../docs/research/pot/crc4ever-limitations.md).

## Load once or install

From this directory, use a Lua-enabled Wireshark build. For one session run

```sh
wireshark -X lua_script:pot.lua -r captures/mpls-polkapot07-r4-eth1.pcap -Y pot
```

On macOS use `/Applications/Wireshark.app/Contents/MacOS/Wireshark` if
the launcher is outside PATH. On Windows use `Wireshark.exe` from the
installation directory with absolute paths to the script and capture.

For automatic loading, find **Personal Lua Plugins** under **About
Wireshark → Folders** or run `tshark -G folders`. Use the reported directory
if it differs from these examples. Create it if needed.

* Linux — copy `pot.lua` into `~/.local/lib/wireshark/plugins/`.
* macOS — copy `pot.lua` into `~/.local/lib/wireshark/plugins/` (Wireshark 5).
* Windows — copy `pot.lua` into `%APPDATA%\Wireshark\plugins\`.

Restart Wireshark. Omit `-X lua_script:pot.lua` when installed. Run the
tests before installing to avoid registering the same protocol twice.
Only load this plugin where experimental EtherType 0x88B5 denotes PolKA PoT.
Other experiments may share that value.

## Wire layout and display filters

Offsets start immediately after 0x88B5. Multibyte integers use network
order (BE). The diagram gives byte offsets, including the first payload byte.

```text
Ethernet | 88 b5 | 0 version | 1 TTL | 2 inner type | 4 route ID (16 bytes)
                 | 20 version/flags | 21 algorithm | 22 length N | 23 epoch
                 | 24 profile ID (4 bytes) | 28 body (N bytes) | 28+N payload
```

| Filter | Offset | Size | Order | Meaning |
|---|---:|---:|---|---|
| pot.polka_version | 0 | 1 B | byte | Unicast, must be 0 |
| pot.ttl | 1 | 1 B | byte | Remaining PolKA hops |
| pot.inner_type | 2 | 2 B | BE | Payload EtherType |
| pot.route_id | 4 | 16 B | raw | Immutable PolKA route bytes |
| pot.version | 20 | 4 bits | high | PoT version 1 |
| pot.flags | 20 | 4 bits | low | All reserved, must be zero |
| pot.reserved0, pot.reserved1, pot.reserved2, pot.reserved3 | 20 | 1 bit each | bits 0–3 | Bit 0 is least significant |
| pot.algorithm | 21 | 1 B | byte | Body selector |
| pot.body_length | 22 | 1 B | byte | Exact body size in bytes |
| pot.epoch | 23 | 1 B | byte | Profile generation |
| pot.profile_id | 24 | 4 B | BE | Nonzero unsigned egress lookup key |
| pot.body | 28 | N B | raw | Entire body in hex |
| pot.proof | 28 | 4 B | BE | Same bytes as body for CRC4EVER, shown as a hex integer |

[potHeader.java](../../../src/org/freertr/pot/potHeader.java) defines N.
[potAlgorithm.java](../../../src/org/freertr/pot/potAlgorithm.java) implements
CRC4EVER CRC-32C with zero seed (0x01) or route-bound seed (0x02), both
N=4. The [design table](../../../docs/research/pot/wire-format.md) omits
0x02 and its introduction overstates minimum overhead. Both add 12 bytes
to plain PolKA, for 32 bytes total. The codec also sizes Shamir M31 (0x10,
8), PathSec HalfSipHash (0x20, 12), SipHash and HMAC (0x21 and 0x22, 16)
and CRC32 (0x2f, 8). These remain opaque until implemented.

The dissector requires 28 bytes before reading the fixed fields and checks
the selected length before accessing the body. Expert filters identify failures.

* `pot.truncated` marks an incomplete fixed header or body.
* `pot.malformed` marks nonzero PolKA version, reserved flags, bad size or zero profile.
* `pot.unsupported` marks an unknown algorithm or PoT version. Java counts
  version mismatches as malformed. The plugin distinguishes them for diagnosis.

All three stop payload dispatch. Following
[ipMpls.deliverPolkaLocal](../../../src/org/freertr/ip/ipMpls.java), the
plugin delegates IPv4 (0x0800), IPv6 (0x86dd) and unicast MPLS (0x8847).
Other payloads remain Data. Plain PolKA (0x8842), PPP and mPolKA have no
PoT registration. See [ADR 0001](../../../docs/adr/0001-pot-ethertype.md).

Java clntPolka prepares the headend body and ipIfc4/ipIfc6 serialize the
header. ifcPolkaPot parses and consumes it. Transit updates the accumulator
and TTL and serializes again, preserving the wire layout. Egress applies
potVerify policy before local delivery. The C, XDP and P4 sources inspected
have no separate PoT wire parser. Control messages and mock tests do not
introduce another encapsulation. Add hardware captures when available.

## TShark and regression tests

```sh
tshark -X lua_script:pot.lua -r captures/mpls-polkapot07-r4-eth1.pcap \
  -Y 'pot.profile_id == 101 && icmp' -T fields -e frame.number -e pot.ttl -e pot.proof
tshark -X lua_script:pot.lua -r captures/mpls-polkapot07-r4-eth1.pcap \
  -Y 'pot.algorithm == 2 && pot.body == cb:d9:2e:cd' -V
tshark -X lua_script:pot.lua -r captures/cases.pcap \
  -Y 'pot.malformed || pot.truncated || pot.unsupported'
python3 tests/check.py
```

Tested with Wireshark and TShark 5.0.0 on macOS. The five mpls-polkapot
files are unchanged [slice 4 evidence](../../../docs/research/pot/evidence/slice4).
Test 07 includes legacy traffic and policy mismatches. Test 08 shows TTL
255 and proof 0 at r1, then TTL 254 and proof 0xe7d5e38f at r2 and r3.

Run `python3 tests/check.py --generate` in the repository to rebuild
cases.pcap from [router vectors](../../../misc/forward/pot_vectors_crc4ever.txt).
Frames 1–6 wrap headend outputs in synthetic Ethernet addresses, 7–12
alter individual fields, 13–17 exercise opaque sizes and 18–48 retain
1 through 31 header bytes. The default run checks fixture reproducibility.

## Decoded packets

Rendered TShark verbose output from test 07, r4 eth1. Frame 1 uses the
zero-seed algorithm and frame 16 uses the route-bound variant.

![Frame 1, profile 101](packet-1.png)

![Frame 16, profile 107](packet-16.png)
