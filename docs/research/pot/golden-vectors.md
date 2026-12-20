# Proof of transit golden vectors

Status: milestone 1 of the M3 sequence (issue #13). Applies to CRC4EVER (0x01 and 0x02); the format is the same for PoT-PolKA and PathSec.

The Java dataplane is the reference implementation. Every backend (the shared p4emu engine and its I/O shells, XDP, BMv2, Tofino) must reproduce these vectors byte for byte before it may advertise a PoT capability. The vectors are generated, never written by hand:

```
java -jar rtr.jar test pot vectors crc4ever misc/forward/pot_vectors_crc4ever.txt
```

`crc4ever` selects both variants; an algorithm name (`crc4ever-crc32c`, `crc4ever-crc32c-rb`) selects one. Without a file name the text goes to the console. CI regenerates the committed file and fails on any difference, so a change in Java behaviour cannot go unnoticed. `test pot golden` checks the vectors' invariants (57 checks); `misc/pot/potref.py` checks them independently (below).

## Where the values come from

Every value is produced by the code the Java dataplane runs, not by a second implementation:

| Step | Java code |
| --- | --- |
| headend: fill the PoT fields | `potHeader.prepareHeadend` → `potAlgorithm.headendBody` (also used by `clntPolka`) |
| headend: write the headers | `potHeader.createHeader` |
| receive: parse, accepted algorithms | `ifcPolkaPot.parse` (also used by `recvPack`) |
| receive: routeID decode, TTL, transit update | `ifcPolkaPot.step` → `ifcPolka.decodeRouteId` (CRC16) and `potAlgorithm.transitUpdate` (also used by `ipMpls.gotPolkaPotPack`) |
| egress: verdict | `potVerify.verdict` = `checkProfile` + `checkPath` → `potAlgorithm.egressCheck` (also used by `potVerify.verify`) |
| egress: expected values | `ifcPolka.encodeRouteIdUni`, `potAlgorithm.egressExpected` (also used by `cfgPotProf`) |
| plain PolKA at a PoT egress | `potVerify.isProtected` (also used by `potVerify.missing`) |

The plain PolKA decode and TTL steps in the generator mirror `ipMpls.gotPolkaPack`; they are the only logic of the generator's own.

## Format 1

A text file, one record per line, fields separated by single spaces. Lines starting with `#` are comments.

```
domain <base> <count>
poly <index> <hex>
vector <name> <key>=<value> ...
```

`domain` and `poly` give the PolKA polynomials (`polka enable <id> 65536 10`): node index `i` has polynomial `poly i`. That polynomial is both the CRC16 key the node decodes routeIDs with and its CRC4EVER node identifier.

All frames are hex, starting at the EtherType (no MAC addresses): `88b5` for PoT, `8842` for plain PolKA, or the inner EtherType for an inner packet.

### Headend records (`role=headend`)

| Field | Meaning |
| --- | --- |
| `alg` | algorithm id, two hex digits |
| `pid`, `pepoch`, `ppath` | profile id (unsigned decimal), epoch, path node indexes with the egress last |
| `ttl` | PolKA TTL written by the headend |
| `routeid` | routeID of `ppath` |
| `init` | initial PoT body; for CRC4EVER the seed (`potroute` will carry it) |
| `in` | inner packet with its EtherType |
| `out` | frame the headend sends |

### Receive records (`role=receive`)

A frame arrives at node `node` on a port where the algorithms in `accept` are enabled. At most one profile is installed (`pid=-` means none).

| Field | Meaning |
| --- | --- |
| `alg` | algorithm the vector exercises |
| `node`, `accept` | local node index; algorithms enabled on the port (`polka pot <algs>`) |
| `pid`, `palg`, `pepoch`, `ppolicy`, `ppath` | installed profile (`ppath=-`: the path does not resolve) |
| `routeid`, `verifier` | expected routeID and verifier material of the profile, as Java computes them (what `potprof` will carry); `-` when unresolved |
| `in` | received frame |
| `result` | `forward`, `deliver` or `drop` |
| `reason` | `transit`, `pass`, `plain`, or the counter name of the failure: `fail`, `route-mismatch`, `stale-epoch`, `alg-mismatch`, `unresolved`, `disabled`, `unknown-profile`, `missing`, `ttl-expired`, `malformed`, `unsupported` |
| `next` | decoded next node index for `forward`, `0` when the packet ends here, `-` when dropped before decoding |
| `out` | forwarded frame, or the delivered inner packet with its EtherType, or `-` |

Under `monitor`, a failing packet has `result=deliver` and the failure as `reason`. `off` drops (`disabled`) whatever the policy would otherwise be. An unknown profile always drops.

## Content of `pot_vectors_crc4ever.txt`

For each variant (0x01, 0x02):

- three complete paths, each with a headend record, one record per transit node and the egress record:
  - p1: nodes 2 3 4, profile 101, inner IPv4. Same as `mpls-polkapot05`: `test pot golden` checks that the frame arriving at node 4 is byte-identical to the injected frame f0.
  - p2: nodes 2 3, profile 100, inner IPv6.
  - p3: nodes 5 7 1 9 3, profile 4294967295 (largest unsigned value), epoch 255 (largest), inner MPLS.
- egress failures on p1, each under enforce and, where it changes the outcome, monitor: wrong proof, modified routeID (still ends at node 4), stale epoch, other variant in the profile, unresolved path, profile off, no profile, TTL expiry at the egress, algorithm not enabled on the port.

Once, independent of the variant:

- parser failures: PolKA version, PoT version, flags, body length, profile 0, unknown algorithm, truncation in the PolKA header, the common header and the body;
- TTL expiry at a transit node;
- plain PolKA: transit, and at the egress on a protected route (enforce drops as `missing`, monitor delivers, off ignores), on an unprotected route, and without a profile.

## Independent vectors

Vectors generated by the code under test can only show that the code still does what it did. A second implementation, `misc/pot/potref.py`, is written from the specifications alone and shares no code with Java: bitwise CRC-32C, GF(2) polynomial arithmetic (the routeID by the Chinese remainder theorem, the decode as a remainder), its own polynomial generation, header layout and receive rules. It is checked against the RFC 3720 CRC-32C test values (`potref.py selftest`).

The two implementations check each other:

| Direction | Command | What it checks |
| --- | --- | --- |
| Python checks Java | `python3 misc/pot/potref.py check misc/forward/pot_vectors_crc4ever.txt` | recomputes every record of the Java vectors (polynomials, routeIDs, verifiers, seeds, frames, results, reasons, next nodes, outputs) |
| Java checks Python | `test pot kat misc/forward/pot_kat_crc4ever.txt` | recomputes every record of the vectors Python computes, with the Java functions (`crc32c`, `generatePolynomial`, `encodeRouteIdUni`, the CRC16 decoder, `hop`, `seed`, `egressExpected`) |

`misc/forward/pot_kat_crc4ever.txt` is generated by `python3 misc/pot/potref.py kat`, one record per line:

```
crc32c <message-hex|-> <crc>
poly <index> <polynomial-hex>
routeid <path> <routeid-hex>
decode <routeid-hex> <node> <next>
hop <prev-hex> <node-id-hex> <next> <result-hex>
proof <alg> <profile> <path> <seed-hex> <proof-hex>
```

The cross-check found a real defect when it was introduced: the Java generator wrote `next=-` for an unknown profile, while this specification says `-` means "dropped before decoding" and an unknown profile is found after the decode (`next=0`). The generator was corrected.

CI runs both directions, regenerates both files and diffs them. The Java command ends with exit code 18 (finished): the CI step accepts only 0 or 18, removes the output file first so a stale file cannot pass, requires the confirmation line and then diffs; a missing or unreadable file is a failed check, never a skipped one.

## Using the vectors in a backend

A conformance runner for a backend:

1. installs the polynomials and, per record, the port algorithms and profile (with `routeid` and `verifier` as given, never recomputed);
2. feeds `in` to the headend or to node `node`;
3. compares the action with `result`, the counter it incremented with `reason`, the next node with `next`, and the output with `out`, byte for byte.

A backend that cannot run a record (for example an algorithm it does not implement) must report it as skipped and must not advertise that algorithm.
