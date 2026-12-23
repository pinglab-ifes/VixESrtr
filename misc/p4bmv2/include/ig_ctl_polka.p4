/*
 * Copyright 2019-present Universidade Federal do Espirito Santo (UFES) and
 *                        Instituto Federal do Espirito Santo (IFES)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed On an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef _IG_CTL_POLKA_P4_
#define _IG_CTL_POLKA_P4_

control IngressControlPOLKA(inout headers hdr,
                            inout ingress_metadata_t ig_md,
                            inout standard_metadata_t ig_intr_md) {

    direct_counter(CounterType.packets_and_bytes) stats;

    /*
     * Proof of transit (CRC4EVER, issue #61), in the order of checks of the Java reference
     * and the shared engine (p4emu_fwd.h, ETHERTYPE_POLKA_POT). Counters are indexed by a
     * slot the controller assigns: port slot * 8 + reason, profile slot * 8 + reason,
     * protected-route slot.
     */
    counter(POT_PORT_TABLE_SIZE * 8, CounterType.packets) pot_port_stats;  // 0 transit 1 ttl 2 malformed 3 unsupported 4 unknown-profile
    counter(POT_PROF_TABLE_SIZE * 8, CounterType.packets) pot_prof_stats;  // 0 pass 1 fail 2 route-mismatch 3 stale-epoch 4 alg-mismatch
    counter(POT_PROF_TABLE_SIZE, CounterType.packets) pot_prot_stats;      // missing: plain PolKA on a protected route

    bit<1>  pp_hit = 0;
    bit<1>  pp_alg1 = 0;
    bit<1>  pp_alg2 = 0;
    bit<32> pp_node = 0;
    bit<32> pp_slot = 0;
    bit<1>  pf_hit = 0;
    bit<8>  pf_alg = 0;
    bit<8>  pf_epoch = 0;
    bit<1>  pf_enforce = 0;
    polka_route_t pf_routeid = 0;
    bit<32> pf_verifier = 0;
    bit<32> pf_slot = 0;
    bit<1>  pr_hit = 0;
    bit<1>  pr_enforce = 0;
    bit<32> pr_slot = 0;

    action act_forward(NextHopId_t nexthop_id) {
        ig_md.nexthop_id = nexthop_id;
        ig_md.ipv4_valid = 0;
        ig_md.ipv6_valid = 0;
        ig_md.mpls0_valid = 0;
        ig_md.mpls1_valid = 0;
    }

    action act_route() {
        ig_md.polka_remove = 1;
        ig_md.pot_remove = 1;
        ig_md.ethertype = hdr.polka.proto;
    }

    table tbl_polka {
        key = {
ig_md.vrf:
            exact;
ig_md.polka_next:
            exact;
        }
        actions = {
            act_forward;
            act_route;
            NoAction;
        }
        size = POLKA_TABLE_SIZE;
        default_action = NoAction();
        counters = stats;
    }

    // potport: 0x88B5 enabled on the receiving port for these algorithms; nodeid is the
    // node polynomial (the CRC4EVER node identifier), which the controller knows
    action act_pot_port(bit<1> alg1, bit<1> alg2, bit<32> nodeid, bit<16> slot) {
        pp_hit = 1;
        pp_alg1 = alg1;
        pp_alg2 = alg2;
        pp_node = nodeid;
        pp_slot = (bit<32>)slot;
    }

    table tbl_pot_port {
        key = {
ig_md.ingress_id:
            exact;
        }
        actions = {
            act_pot_port;
            @defaultonly NoAction;
        }
        size = POT_PORT_TABLE_SIZE;
        const default_action = NoAction();
    }

    // potprof: the egress verifier of a profile
    action act_pot_prof(bit<8> alg, bit<8> epoch, bit<1> enforce, polka_route_t routeid, bit<32> verifier, bit<16> slot) {
        pf_hit = 1;
        pf_alg = alg;
        pf_epoch = epoch;
        pf_enforce = enforce;
        pf_routeid = routeid;
        pf_verifier = verifier;
        pf_slot = (bit<32>)slot;
    }

    table tbl_pot_prof {
        key = {
ig_md.vrf:
            exact;
hdr.pot.profile:
            exact;
        }
        actions = {
            act_pot_prof;
            @defaultonly NoAction;
        }
        size = POT_PROF_TABLE_SIZE;
        const default_action = NoAction();
    }

    // the routeIDs that installed profiles protect (ADR-0006 section 9); enforce if any
    // profile on the route enforces
    action act_pot_prot(bit<1> enforce, bit<16> slot) {
        pr_hit = 1;
        pr_enforce = enforce;
        pr_slot = (bit<32>)slot;
    }

    table tbl_pot_prot {
        key = {
ig_md.vrf:
            exact;
hdr.polka.routeid:
            exact;
        }
        actions = {
            act_pot_prot;
            @defaultonly NoAction;
        }
        size = POT_PROF_TABLE_SIZE;
        const default_action = NoAction();
    }

    apply {
        if ((ig_md.polka_valid == 0) && (ig_md.pot_valid == 0)) {
            return;
        }
        bit<32> pidx = 0;
        if (ig_md.pot_valid == 1) {
            // a controller that is gone or silent leaves no PoT path open
            if (ig_md.pot_live == 0) {
                ig_md.dropping = 1;
                return;
            }
            tbl_pot_port.apply();
            if (pp_hit == 0) {
                ig_md.pot_punt = 1;
                return;
            }
            pidx = pp_slot * 8;
            if (!hdr.polka.isValid() || !hdr.pot.isValid() || (hdr.polka.version != 0) ||
                (hdr.pot.version != 1) || (hdr.pot.reserved != 0)) {
                pot_port_stats.count(pidx + 2);
                ig_md.dropping = 1;
                return;
            }
            if ((hdr.pot.alg != 1) && (hdr.pot.alg != 2)) {
                pot_port_stats.count(pidx + 3);
                ig_md.dropping = 1;
                return;
            }
            if ((hdr.pot.len != 4) || (hdr.pot.profile == 0) || !hdr.pot_body.isValid()) {
                pot_port_stats.count(pidx + 2);
                ig_md.dropping = 1;
                return;
            }
            if (((hdr.pot.alg == 1) && (pp_alg1 == 0)) || ((hdr.pot.alg == 2) && (pp_alg2 == 0))) {
                pot_port_stats.count(pidx + 3);
                ig_md.dropping = 1;
                return;
            }
            if (hdr.polka.ttl <= 1) {
                pot_port_stats.count(pidx + 1);
                ig_md.dropping = 1;
                return;
            }
        }
        bit<112> ndata = (bit<112>) (hdr.polka.routeid >> 16);
        bit<16> diff = (bit<16>) hdr.polka.routeid;
        bit<16> nres = 0;
        // crc16_custom: the controller sets the node polynomial (init 0, xorout 0,
        // not reflected), matching ifcPolka.decodeRouteIdCrc in Java.
        // v1model returns base + (crc % max), so max must be 2^16 to keep all 16 bits.
        hash(nres, HashAlgorithm.crc16_custom, 16w0, { ndata }, 32w65536);
        ig_md.polka_next = nres ^ diff;
        switch (tbl_polka.apply().action_run) {
            act_forward: {
                if (ig_md.pot_valid == 1) {
                    // CRC4EVER hop: CRC-32C(nodeID || out || proof); the controller programs
                    // and confirms this crc32_custom calculation before any PoT entry
                    bit<32> proof = 0;
                    hash(proof, HashAlgorithm.crc32_custom, 32w0,
                         { pp_node, ig_md.polka_next, hdr.pot_body.proof }, 64w0x100000000);
                    hdr.pot_body.proof = proof;
                    pot_port_stats.count(pidx + 0);
                }
            }
            act_route: {
                if (ig_md.pot_valid == 1) {
                    tbl_pot_prof.apply();
                    if (pf_hit == 0) {
                        pot_port_stats.count(pidx + 4);
                        ig_md.dropping = 1;
                        return;
                    }
                    bit<32> fidx = pf_slot * 8;
                    bit<1> bad = 1;
                    if (hdr.pot.alg != pf_alg) {
                        pot_prof_stats.count(fidx + 4);
                    } else if (hdr.pot.epoch != pf_epoch) {
                        pot_prof_stats.count(fidx + 3);
                    } else if (hdr.polka.routeid != pf_routeid) {
                        pot_prof_stats.count(fidx + 2);
                    } else if (hdr.pot_body.proof != pf_verifier) {
                        pot_prof_stats.count(fidx + 1);
                    } else {
                        pot_prof_stats.count(fidx + 0);
                        bad = 0;
                    }
                    if ((bad == 1) && (pf_enforce == 1)) {
                        ig_md.dropping = 1;
                        return;
                    }
                } else if (hdr.polka.version == 0) {
                    // plain PolKA ending here on a protected route: the header was stripped
                    tbl_pot_prot.apply();
                    if (pr_hit == 1) {
                        pot_prot_stats.count(pr_slot);
                        if ((pr_enforce == 1) || (ig_md.pot_live == 0)) {
                            ig_md.dropping = 1;
                            return;
                        }
                    }
                }
            }
            default: {
                if (ig_md.pot_valid == 1) {
                    ig_md.dropping = 1;
                    return;
                }
            }
        }
    }
}

#endif // _IG_CTL_POLKA_P4_
