/*
 * CRC4EVER conformance probe for BMv2 (issue #61, stage B1).
 *
 * CRC4EVER uses CRC-32C (polynomial 0x1EDC6F41, initial value and final XOR 0xFFFFFFFF,
 * reflected input and output) in two places (docs/research/pot/golden-vectors.md):
 *   hop:  proof' = CRC32C(nodeID(32) || out(16) || proof(32)), at every transit node;
 *         nodeID is the node's PolKA polynomial, out the decoded next hop
 *   seed: PoT0   = CRC32C(profile(32) || routeID(128)), at the headend of algorithm 0x02
 *         (algorithm 0x01 starts from 0 and needs no hash)
 * router.p4 computes the hop (include/ig_ctl_polka.p4); the 0x02 seed is computed by Java
 * and carried in potroute (ADR-0006 section 6), so the dataplane never needs it. The probe
 * computes both with crc32_custom: the seed as a second check of BMv2's CRC-32C, over a
 * longer input. Each hash() call is a separate BMv2 calculation whose parameters the
 * control plane must set with set_crc32_parameters. mode 1 writes the hop result, mode 2 the seed result into
 * probe.result; the packet is sent back on port 0.
 */
#include <core.p4>
#include <v1model.p4>

header ethernet_t { bit<48> dst; bit<48> src; bit<16> ethertype; }
header probe_t {
    bit<8>   mode;
    bit<32>  nodeid;
    bit<16>  outport;
    bit<32>  proof;
    bit<32>  profile;
    bit<128> routeid;
    bit<32>  result;
}
struct headers { ethernet_t ethernet; probe_t probe; }
struct metadata { }

parser P(packet_in pkt, out headers hdr, inout metadata md, inout standard_metadata_t sm) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ethertype) { 0x88b6: probe; default: accept; }
    }
    state probe { pkt.extract(hdr.probe); transition accept; }
}

control VC(inout headers hdr, inout metadata md) { apply { } }

control I(inout headers hdr, inout metadata md, inout standard_metadata_t sm) {
    apply {
        sm.egress_spec = 0;
        if (hdr.probe.isValid()) {
            bit<32> h = 0;
            bit<32> s = 0;
            hash(h, HashAlgorithm.crc32_custom, 32w0,
                 { hdr.probe.nodeid, hdr.probe.outport, hdr.probe.proof }, 64w0x100000000);
            hash(s, HashAlgorithm.crc32_custom, 32w0,
                 { hdr.probe.profile, hdr.probe.routeid }, 64w0x100000000);
            if (hdr.probe.mode == 1) {
                hdr.probe.result = h;
            } else if (hdr.probe.mode == 2) {
                hdr.probe.result = s;
            }
        }
    }
}

control E(inout headers hdr, inout metadata md, inout standard_metadata_t sm) { apply { } }
control CC(inout headers hdr, inout metadata md) { apply { } }
control D(packet_out pkt, in headers hdr) { apply { pkt.emit(hdr); } }

V1Switch(P(), VC(), I(), E(), CC(), D()) main;
