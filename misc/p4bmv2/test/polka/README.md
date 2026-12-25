# PolKA on BMv2: conformance tests

Tests for the experimental PolKA support in the BMv2 dataplane (issue #22). They need a Linux host with Docker and JDK 21+, and use the official images `p4lang/p4c` and `p4lang/behavioral-model`.

| File | Purpose |
| --- | --- |
| `PolkaVectors.java` | generates golden vectors with the Java reference `ifcPolka.decodeRouteIdCrc`, cross-checked against the unsigned GF(2) remainder `routeID mod nodeID` |
| `polka_vectors.txt` | the generated vectors (106 lines, seed 20261219) |
| `polka_hash.p4` | probe program with the same `hash()` call as `include/ig_ctl_polka.p4`; writes the decoded value into the packet |
| `run_vectors.py` | runs the vectors through BMv2 `crc16_custom`, one switch run per node polynomial, plus a wrong-polynomial and an unprogrammed control |
| `pot_hash.p4` | CRC4EVER probe (#61, B1): the hop and 0x02 seed CRC-32C calculations with `crc32_custom`, as `router.p4` will have them |
| `run_pot_vectors.py` | runs the CRC4EVER Java golden vectors and `misc/pot/potref.py` vectors through `pot_hash.p4`, with five wrong-parameter controls |
| `test_pot.py`, `run_pot.sh` | CRC4EVER through the full `router.p4` (#61, B2): `forwarder.py --polka --pot` with a scripted control plane. It covers message validation, every golden vector (headend, transit, egress, every reason), epoch change, legacy PolKA next to PoT, the stale-state scenarios of ADR-0006 section 12.3, and the idle timeout (#66, section G) |
| `test_failclosed.py` | runs `simple_switch_grpc` and the real `forwarder.py --polka` with a fake control plane, and counts `tbl_polka` entries after each step |
| `e2e/` | phase F2: a freeRtr p4lang self-test (`cfg/p4lang-rout180.tst`, `181`) run end to end in Containerlab, with BMv2 instead of the KVM VM; and #61 B3: the proof of transit tests `p4lang-polkapot01`–`03` with both CRC4EVER algorithms, BMv2 port captures checked against `potref.py`, and controller loss, controller disconnection and switch restart (`run_pot_e2e.sh`) |
| `test_forwarding.py`, `run_forwarding.sh`, `Dockerfile` | phase F1: packets through the full `router.p4` (headend IPv4/IPv6, transit, egress, TTL, polynomial change) in a privileged test container with veth ports |

## Running

From the repository root:

```
cd src && ./d.sh && ./cj.sh && ./cp.sh && cd ..
cd misc/p4bmv2
docker run --rm -u $(id -u):$(id -g) -v "$PWD:/p4" -w /p4 p4lang/p4c \
  p4c-bm2-ss --Wwarn --std p4-16 --target bmv2 --arch v1model --p4runtime-files router.txtpb -o router.json router.p4
cd test/polka

# 1. golden vectors (regenerate and compare with the committed file)
javac -cp ../../../../src/rtr.jar -d /tmp/polkavec PolkaVectors.java
java -cp ../../../../src/rtr.jar:/tmp/polkavec PolkaVectors | diff - polka_vectors.txt

# 2. vectors through BMv2
docker run --rm -u $(id -u):$(id -g) -v "$PWD:/p4" -w /p4 p4lang/p4c p4c-bm2-ss --std p4-16 -o polka_hash.json polka_hash.p4
python3 run_vectors.py polka_vectors.txt polka_hash.json p4lang/behavioral-model

# 2b. CRC4EVER CRC-32C through BMv2 (issue #61)
docker run --rm -u $(id -u):$(id -g) -v "$PWD:/p4" -w /p4 p4lang/p4c p4c-bm2-ss --std p4-16 -o pot_hash.json pot_hash.p4
python3 run_pot_vectors.py ../../../forward/pot_vectors_crc4ever.txt pot_hash.json p4lang/behavioral-model

# 2c. proof of transit through router.p4 (issue #61, B2; privileged container, about 9 minutes)
./run_pot.sh

# 3. fail-closed polynomial programming
python3 test_failclosed.py ../.. p4lang/behavioral-model

# 4. forwarding through router.p4 (builds the test image, runs a privileged container)
./run_forwarding.sh

# 5. end to end with freeRtr routers (needs containerlab; about 10 minutes each)
e2e/run_e2e.sh p4lang-rout180
e2e/run_e2e.sh p4lang-rout181

# 6. proof of transit end to end (issue #61, B3; containerlab, user in clab_admins; 5 to 8 minutes a case)
e2e/run_pot_e2e.sh /tmp/b3 p4lang-polkapot01:crc32c:pot:res p4lang-polkapot02:rb:pot:res \
  p4lang-polkapot03:crc32c:pot p4lang-rout180:-:nopot
```

`run_vectors.py` needs `python3-scapy`. Both scripts exit non-zero on any failure. `test_failclosed.py` uses the host network and ports 9080, 9090 and 9559; its run directories (`polka-fw-runs/`) contain root-owned files from the container. `run_forwarding.sh` runs in its own network namespace and changes nothing on the host network.

## What the tests established

- BMv2 `crc16_custom` with the node polynomial, initial value 0, final XOR 0 and no reflection matches the Java decode for all 106 vectors, including decoded values `0x0000` and `0xFFFF`.
- An unprogrammed `crc16_custom` still decodes and forwards packets, with wrong values. `simple_switch_CLI` exits 0 when it rejects a command. Hence `forwarder.py` installs `tbl_polka` entries only after confirmed programming.
- BMv2 has one polynomial per switch and no way to read it back.
- Through the full `router.p4`: headend encapsulation sets the PolKA TTL from the inner TTL minus one and keeps the inner TTL; transit changes only the PolKA TTL; egress removes the header and routes; an unknown index, a PolKA TTL of 1, or a missing polynomial drop the packet (not punted to the CPU).

- BMv2 `crc32_custom` set to CRC-32C (`set_crc32_parameters <calc> 0x1edc6f41 0xffffffff 0xffffffff true true`) matches the CRC4EVER hop and 0x02 seed for all 117 vectors: 17 from the Java golden vectors and 100 from `potref.py`. Each `hash()` call is its own calculation. An unprogrammed one silently computes CRC-32 instead, so every calculation must be programmed and confirmed before a PoT entry is installed. Evidence: `docs/research/pot/evidence/bmv2/`.

## Proof of transit (CRC4EVER) on BMv2

Opt in with `forwarder.py --polka --pot`. Without `--pot` nothing changes: no PoT token is announced, PoT messages are ignored, and 0x88B5 frames are dropped because the lease is never written.

- **Dataplane** (`include/ig_ctl_polka.p4`, `ig_ctl_pot.p4`, `hdr_pot.p4`; parser and headend actions in `ig_prs_main.p4`, `ig_ctl_ipv4.p4`, `ig_ctl_ipv6.p4`):
  - The checks follow the order of the Java reference and the shared engine.
  - Transit updates the proof with the `crc32_custom` hop, CRC-32C(nodeID ‖ out ‖ proof). The nodeID is the PolKA node polynomial.
  - Egress verifies against `tbl_pot_prof` and applies enforce or monitor.
  - Plain PolKA ending on a protected routeID (`tbl_pot_prot`) counts as `missing`.
  - The headend (`potroute4/6`) writes the PolKA and PoT headers and the body Java computed.
  - Counters are indexed by a slot per port, profile and protected route.
- **Controller** (`forwarder.py`, `PotState`):
  - At startup it loads the pipeline, which resets every table and register. It then programs the hop calculation with CRC-32C over Thrift, which raises on a refusal instead of exiting 0. Next it removes any PoT entry left on the switch and starts the lease. Only then does it send `capabilities`.
  - Every `potport`, `potprof` and `potroute` is validated field by field (ADR-0006 section 6), applied in full or not at all, and answered with one `potstate`.
  - A refused `potroute` leaves its prefix punted to Java.
  - `potport_cnt` and `potprof_cnt` are reported every 2 s.
- **Ownership of a key (ADR-0009 section 3):** a delete must use the message of the kind its key holds. On a `potroute` key only `potroute_del` deletes; `potroute_del` does not delete the controller's punt (`myaddr`), even when it fails validation, but does delete the punt the forwarder installed for a refused `potroute`. Any other delete is refused, logged with `ownership-refused` and its count, and the entry stays; a refused `potroute_del` is answered `fail ownership-refused`.
- **Stale state (ADR-0006 section 12.3)** is handled by the lease:
  - `pot_lease` holds a deadline in the switch's own clock: microseconds since start, the clock of `ingress_global_timestamp`, read with `get_time_elapsed_us`. The forwarder writes now + 3 s every second.
  - When the deadline passes, every PoT path drops: 0x88B5 frames, `potroute` traffic (never sent plain), and plain PolKA on protected routes. Non-PoT forwarding is unaffected.
  - When the control connection closes, the forwarder expires the lease, replaces each `potroute` by a drop on its key (never deleted, so no covering route takes the prefix: ADR-0009), deletes every other PoT entry and exits.
  - If the switch stops answering, the lease refresh fails and the forwarder exits.
  - If no line arrives from the controller for `--pot-idle` seconds (default 100, at least 5), the forwarder takes the closed-connection path: lease expired, each `potroute` replaced by a drop, the other entries deleted, connection shut, exit (#66). Any line counts, Java's `keepalive` included; Java sends one every 31 export rounds, about 31 s with `export-interval 1000`. This closes PoT when the controller goes silent with the TCP connection still open, which the lease alone cannot see: the forwarder renews it.

Limitations specific to BMv2 are listed in `docs/research/pot/evidence/bmv2/README.md`.

## End-to-end lab (e2e/)

`p4lang-rout180`/`181` normally boot BMv2 in a QEMU VM with `-enable-kvm` and `img/p4bmv2.img`. `e2e/` runs the same tests without KVM:

- `tst2clab.py` turns the `.tst` file into a Containerlab lab: each `addrouter` becomes a freeRtr container with the test's own configuration, the `addother` dataplane becomes the BMv2 node `dp`, and links follow the test's `$Na$`/`$Nb$` tokens. A telnet server is added in `vrf v1` for the runner.
- `Dockerfile.freertr` builds a router image from this checkout's `rtr.jar`; `rawInt` bridges each freeRtr interface to the container's Linux interface. `freertr-entry.sh` keeps restarting `rawInt`, which exits while freeRtr is not yet listening.
- `dp-entry.sh` starts `simple_switch_grpc` with the port layout of `misc/p4bmv2/r.sh` and `forwarder.py --polka`, connecting to the controller at 10.10.10.227 as in the original test.
- `run_tping.py` runs the test's `tping` lines over telnet with the tester's semantics (up to rounds + 1 pings, one second apart).
- `dp-evidence.sh` reads BMv2's per-entry hit counters before teardown, to show that the dataplane, not the controller's software path, handled PolKA.

### Proof of transit end to end (issue #61, B3)

`run_pot_e2e.sh OUT CASE...` runs each case in a fresh lab and keeps everything in `OUT/<case>/`. A case is `<test>:<variant>:<mode>[:res|:obs]`:

- **test:** a `cfg/` test. `p4lang-polkapot01`: BMv2 is the headend (potroute). `02`: BMv2 is transit and egress, with the negatives route-mismatch and missing in enforce. `03`: a refused potroute is punted, never left to a covering route. `p4lang-rout180`/`181`: legacy PolKA.
- **variant:** `crc32c` runs the committed test. `rb` is the same test with `crc4ever-crc32c-rb` (0x02) everywhere (`potvariant.py`: interfaces, every profile on the headends and verifiers, the expected install keys); the `cfg/` files stay as they are, because they run on the C dataplanes in CI. `-` is for the tests without PoT.
- **mode:** `pot` runs `forwarder.py --polka --pot`. `nopot` runs `forwarder.py --polka`, as before B2; the r1 expectations that need an offload are replaced by expectations that nothing is installed, and tping rounds are capped at 1. A test with `e2e/nopot-baseline/<test>.txt` must give exactly those outcomes (`outcomes.py`: every ping and dping verdict and every failed counter check). The baseline was taken with the dataplane of before B2 (integration/pot d68ead118a). `p4lang-polkapot02` has one: without `--pot`, BMv2 does not carry proof of transit (neither before nor after B2), so the pings through its PoT tunnels fail the same way.
- **res:** then `resilience.py` in the same lab; **obs** records it without counting it (for `nopot`).

The pieces:

- `dp-entry.sh` supervises `simple_switch_grpc` and `forwarder.py`. Either is started again when it exits. The forwarder options come from `/dp/fwd-args`. While `/dp/hold` exists, nothing is started again (the outage windows of `resilience.py`). Every start and exit is logged with its time in `events.log`.
- `run_script.py` runs the whole test script, with the semantics of `userTester.java`: `tping`, `dping` (the byte counters of r1's software path must grow by less than 500 kB), `send`, `sync`, `pcap`, `output` and the output block, which writes the `.pot` file that `.github/scripts/pot-expect.py` checks. It marks the measured phase (from the first `clear polka pot counters`) in `marks.txt`.
- `dp-capture.sh` captures every BMv2 port in each direction (`cap/eth<N>-in.pcap`, `-out.pcap`; eth2 is the CPU port) and the control channel (`cap/ctl.pcap`, the ADR-0006 messages in plain text).
- `pote2e.py` checks the captures. Every proof is recomputed with `misc/pot/potref.py`, which shares no code with `forwarder.py`, `router.p4` or Java:
  - transit: routeID, profile, algorithm and epoch kept, TTL one less, and the proof equal to `hop(received, POLY[1], next)`;
  - headend: the proof equal to `seed(alg, profile, routeID)`, the routeID ending at the verifier, and never a received egress header sent on;
  - every frame carries the algorithm of the variant;
  - in the measured phase, no PolKA or PoT frame on the CPU port (no Java fallback), and none to a negative destination delivered;
  - in every outage window, nothing to a protected destination leaves BMv2 on its segment port;
  - over the whole run, a packet to a protected destination leaves its segment port only as PoT.
- `resilience.py` runs four phases, each held for 15 s with protected probes that must fail and plain-PolKA probes that must pass, then released, with the recovery time measured:
  - **agent-kill:** `forwarder.py` is killed with SIGKILL; its entries stay and the lease must close every protected path;
  - **ctl-clear:** r1 runs `clear p4lang p4`;
  - **switch-kill:** `simple_switch_grpc` is killed with SIGKILL;
  - **partition** (#66, with `--pot` only): the management link of BMv2 drops every packet both ways (`tc` matchall), so no connection closes. The forwarder must leave by itself within its default idle timeout (100 s) and a few seconds, against Java's real keepalive cadence; the window starts there, and the partition is lifted with the hold.

  After each phase, r1 must show every PoT entry installed again. Over the whole run, the verifiers must count no fail and no missing.
- `dp-evidence.sh` also dumps the PoT tables, the potroute hit counters, the PoT counters and the lease register.
