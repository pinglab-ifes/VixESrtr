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

#ifdef HAVE_POLKA

control IngressControlPOLKA(
    inout headers hdr,
    inout ingress_metadata_t ig_md,
    in ingress_intrinsic_metadata_t ig_intr_md,
    inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
    inout ingress_intrinsic_metadata_for_tm_t ig_tm_md)
{

    CRCPolynomial<bit<16>>(
        coeff    = (65539 & 0xffff),
        reversed = false,
        msb      = false,
        extended = false,
        init     = 16w0x0000,
        xor      = 16w0x0000) poly;
    Hash<bit<16>>(HashAlgorithm_t.CUSTOM, poly) hash;

    // per (vrf, index) hit counter, reported to freertr as polka_cnt
    DirectCounter< bit<64> > (CounterType_t.PACKETS_AND_BYTES) stats;

    action act_forward(NextHopId_t nexthop_id) {
        stats.count();
        ig_md.nexthop_id = nexthop_id;
        ig_md.ipv4_valid = 0;
        ig_md.ipv6_valid = 0;
#ifdef HAVE_MPLS
        ig_md.mpls0_valid = 0;
        ig_md.mpls1_valid = 0;
#endif
    }

    action act_route() {
        // a direct counter has to run in every action of the table
        stats.count();
        ig_md.polka_remove = 1;
#ifdef HAVE_POLKA_POT
        ig_md.pot_remove = 1;
#endif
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
            @defaultonly NoAction;
        }
        size = POLKA_TABLE_SIZE;
        default_action = NoAction();
        counters = stats;
    }


#ifdef HAVE_POLKA_POT
    /*
     * Proof of transit (CRC4EVER, issue #17), in the order of checks of the Java reference,
     * the shared engine and BMv2 (misc/p4bmv2/include/ig_ctl_polka.p4). Differences forced
     * by the target, same behaviour:
     *  - the CRC-32C of the hop is a fixed calculation, nothing is programmed at runtime;
     *  - each counter array is counted once per packet, at an index computed before;
     *  - the routeID of a profile is not compared as a 128-bit field but matched in
     *    tbl_pot_route (vrf, profile, routeid), one entry per installed profile.
     * Counter index: slot * 8 + reason, slots assigned by the controller.
     */
    CRCPolynomial<bit<32>>(
        coeff    = 32w0x1EDC6F41,
        reversed = true,
        msb      = false,
        extended = false,
        init     = 32w0xFFFFFFFF,
        xor      = 32w0xFFFFFFFF) crc32c;
    Hash<bit<32>>(HashAlgorithm_t.CUSTOM, crc32c) hop;

    // a counter index must be a field or a hash output: slot * 8 + reason is the identity
    // hash of {slot, reason} (POT_PORT_TABLE_SIZE 256, POT_PROF_TABLE_SIZE 512)
    Counter<bit<32>, bit<11>>(POT_PORT_TABLE_SIZE * 8, CounterType_t.PACKETS) pot_port_stats;  // 0 transit 1 ttl 2 malformed 3 unsupported 4 unknown-profile
    Counter<bit<32>, bit<12>>(POT_PROF_TABLE_SIZE * 8, CounterType_t.PACKETS) pot_prof_stats;  // 0 pass 1 fail 2 route-mismatch 3 stale-epoch 4 alg-mismatch
    Counter<bit<32>, bit<9>>(POT_PROF_TABLE_SIZE, CounterType_t.PACKETS) pot_prot_stats;       // missing: plain PolKA on a protected route
    Hash<bit<11>>(HashAlgorithm_t.IDENTITY) pot_port_idx;
    Hash<bit<12>>(HashAlgorithm_t.IDENTITY) pot_prof_idx;

    bit<1>  pp_hit = 0;
    bit<1>  pp_alg1 = 0;
    bit<1>  pp_alg2 = 0;
    bit<32> pp_node = 0;
    bit<8>  pp_slot = 0;
    bit<1>  pf_hit = 0;
    bit<8>  pf_alg = 0;
    bit<8>  pf_epoch = 0;
    bit<1>  pf_enforce = 0;
    bit<32> pf_verifier = 0;
    bit<9>  pf_slot = 0;
    bit<1>  rt_ok = 0;
    bit<1>  pr_hit = 0;
    bit<1>  pr_enforce = 0;
    bit<9>  pr_slot = 0;

    // potport: 0x88B5 enabled on the receiving port for these algorithms; nodeid is the
    // node polynomial (the CRC4EVER node identifier), which the controller knows
    action act_pot_port(bit<1> alg1, bit<1> alg2, bit<32> nodeid, bit<16> slot) {
        pp_hit = 1;
        pp_alg1 = alg1;
        pp_alg2 = alg2;
        pp_node = nodeid;
        pp_slot = (bit<8>)slot;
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
    action act_pot_prof(bit<8> alg, bit<8> epoch, bit<1> enforce, bit<32> verifier, bit<16> slot) {
        pf_hit = 1;
        pf_alg = alg;
        pf_epoch = epoch;
        pf_enforce = enforce;
        pf_verifier = verifier;
        pf_slot = (bit<9>)slot;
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

    // the routeID of each installed profile: a hit means no route-mismatch
    action act_pot_route() {
        rt_ok = 1;
    }

    table tbl_pot_route {
        key = {
ig_md.vrf:
            exact;
hdr.pot.profile:
            exact;
hdr.polka.routeid:
            exact;
        }
        actions = {
            act_pot_route;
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
        pr_slot = (bit<9>)slot;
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

    // the header checks of the reference, in its order, as one lookup: the first entry
    // that matches wins (priority by position), the default is malformed
    bit<1> chk_bad = 0;
    bit<3> chk_reason = 0;
    action act_pot_check(bit<1> bad, bit<3> reason) {
        chk_bad = bad;
        chk_reason = reason;
    }

    table tbl_pot_check {
        key = {
hdr.polka.isValid():
            ternary;
hdr.pot.isValid():
            ternary;
hdr.pot_body.isValid():
            ternary;
hdr.polka.version:
            ternary;
hdr.pot.version:
            ternary;
hdr.pot.reserved:
            ternary;
hdr.pot.alg:
            ternary;
hdr.pot.len:
            ternary;
hdr.pot.profile:
            ternary;
pp_alg1:
            ternary;
pp_alg2:
            ternary;
hdr.polka.ttl:
            ternary;
        }
        actions = {
            act_pot_check;
        }
        size = 16;
        const entries = {
            // headers present and sane, algorithm 1: profile 0, alg not enabled, ttl, ok
            (true, true, true, 0, 1, 0, 1, 4, 0, _, _, _) : act_pot_check(1, 2);
            (true, true, true, 0, 1, 0, 1, 4, _, 0, _, _) : act_pot_check(1, 3);
            (true, true, true, 0, 1, 0, 1, 4, _, _, _, 0) : act_pot_check(1, 1);
            (true, true, true, 0, 1, 0, 1, 4, _, _, _, 1) : act_pot_check(1, 1);
            (true, true, true, 0, 1, 0, 1, 4, _, _, _, _) : act_pot_check(0, 0);
            // the same for algorithm 2
            (true, true, true, 0, 1, 0, 2, 4, 0, _, _, _) : act_pot_check(1, 2);
            (true, true, true, 0, 1, 0, 2, 4, _, _, 0, _) : act_pot_check(1, 3);
            (true, true, true, 0, 1, 0, 2, 4, _, _, _, 0) : act_pot_check(1, 1);
            (true, true, true, 0, 1, 0, 2, 4, _, _, _, 1) : act_pot_check(1, 1);
            (true, true, true, 0, 1, 0, 2, 4, _, _, _, _) : act_pot_check(0, 0);
            // headers sane, a known algorithm with another length: malformed
            (true, true, _, 0, 1, 0, 1, _, _, _, _, _) : act_pot_check(1, 2);
            (true, true, _, 0, 1, 0, 2, _, _, _, _, _) : act_pot_check(1, 2);
            // headers sane, another algorithm: unsupported
            (true, true, _, 0, 1, 0, _, _, _, _, _, _) : act_pot_check(1, 3);
        }
        const default_action = act_pot_check(1, 2);
    }

    // the egress verdict of the reference, in its order (alg, epoch, route, proof), from
    // the differences between the packet and the profile; enforce decides the drop
    bit<1> vd_drop = 0;
    bit<3> vd_reason = 0;
    action act_pot_verdict(bit<1> drop, bit<3> reason) {
        vd_drop = drop;
        vd_reason = reason;
    }

    bit<8>  d_alg = 0;
    bit<8>  d_epoch = 0;
    bit<32> d_proof = 0;
    table tbl_pot_verdict {
        key = {
d_alg:
            ternary;
d_epoch:
            ternary;
rt_ok:
            ternary;
d_proof:
            ternary;
pf_enforce:
            exact;
        }
        actions = {
            act_pot_verdict;
        }
        size = 16;
        const entries = {
            (0, 0, 1, 0, 0) : act_pot_verdict(0, 0);
            (0, 0, 1, 0, 1) : act_pot_verdict(0, 0);
            (0, 0, 1, _, 0) : act_pot_verdict(0, 1);
            (0, 0, 1, _, 1) : act_pot_verdict(1, 1);
            (0, 0, 0, _, 0) : act_pot_verdict(0, 2);
            (0, 0, 0, _, 1) : act_pot_verdict(1, 2);
            (0, _, _, _, 0) : act_pot_verdict(0, 3);
            (0, _, _, _, 1) : act_pot_verdict(1, 3);
            (_, _, _, _, 0) : act_pot_verdict(0, 4);
            (_, _, _, _, 1) : act_pot_verdict(1, 4);
        }
        const default_action = act_pot_verdict(1, 4);
    }
#endif

#ifdef HAVE_MPOLKA
    // M-POLKA: the 16 bit crc result is a bitmap: bit0 = deliver locally,
    // bit(i+1) = copy to the i-th neighbor of the vrf (see mpolkaidx).
    action act_mpolka_route() {
        ig_md.polka_remove = 1;
        ig_md.ethertype = hdr.polka.proto;
    }

    // replicate through the packet replication engine; the egress
    // tbl_mcast (key: sess, rid) selects the nexthop of each copy
    action act_mpolka_repl(bit<16> mgid, bit<16> sess) {
        ig_md.ipv4_valid = 0;
        ig_md.ipv6_valid = 0;
#ifdef HAVE_MPLS
        ig_md.mpls0_valid = 0;
        ig_md.mpls1_valid = 0;
#endif
        ig_md.mpolka_repl = 1;
        ig_md.clone_session = sess;
        ig_tm_md.mcast_grp_a = mgid;
        hdr.internal.setValid();
        hdr.internal.reason = INTREAS_MCAST;
        hdr.internal.clone_session = sess;
    }

    table tbl_mpolka {
        key = {
ig_md.vrf:
            exact;
ig_md.polka_next:
            exact;
        }
        actions = {
            act_mpolka_route;
            act_mpolka_repl;
            NoAction;
        }
        size = MPOLKA_TABLE_SIZE;
        default_action = NoAction();
    }
#endif

#ifdef HAVE_POLKA_POT
    apply {
        bit<1> drop = 0;
        bit<1> punt = 0;
        bit<1> pcount = 0;
        bit<3> preason = 0;
        bit<1> fcount = 0;
        bit<1> rcount = 0;
        if ((ig_md.polka_valid == 1) || (ig_md.pot_valid == 1)) {
            // everything keyed on the headers is looked up at once; the decisions follow
            bit<112> ndata = (bit<112>) (hdr.polka.routeid >> 16);
            bit<16> diff = (bit<16>) hdr.polka.routeid;
            bit<16> nres = hash.get(ndata);
            ig_md.polka_next = nres ^ diff;
            if (ig_md.pot_valid == 1) {
                tbl_pot_port.apply();
                tbl_pot_prof.apply();
                tbl_pot_route.apply();
            } else {
                tbl_pot_prot.apply();
            }
            // CRC4EVER hop: CRC-32C(nodeID || out || proof), used only on PoT transit (a
            // hash inside a branch of the switch below does not build on Tofino 2)
            bit<32> next_proof = hop.get({ pp_node, ig_md.polka_next, hdr.pot_body.proof });
            bit<1> pot_ok = 0;
            if (ig_md.pot_valid == 1) {
                tbl_pot_check.apply();
                d_alg = hdr.pot.alg ^ pf_alg;
                d_epoch = hdr.pot.epoch ^ pf_epoch;
                d_proof = hdr.pot_body.proof ^ pf_verifier;
                tbl_pot_verdict.apply();
                if (ig_md.pot_live == 0) {
                    // a controller that is gone or silent leaves no PoT path open
                    drop = 1;
                } else if (pp_hit == 0) {
                    punt = 1;
                } else if (chk_bad == 1) {
                    pcount = 1;
                    preason = chk_reason;
                    drop = 1;
                } else {
                    pot_ok = 1;
                }
            }
#ifdef HAVE_MPOLKA
            if ((ig_md.pot_valid == 0) && (hdr.polka.version != 0)) {
                tbl_mpolka.apply();
            } else
#endif
            if ((ig_md.pot_valid == 0) || (pot_ok == 1)) {
                switch (tbl_polka.apply().action_run) {
                    act_forward: {
                        if (ig_md.pot_valid == 1) {
                            hdr.pot_body.proof = next_proof;
                            pcount = 1;
                            preason = 0;
                        }
                    }
                    act_route: {
                        if (ig_md.pot_valid == 1) {
                            if (pf_hit == 0) {
                                pcount = 1;
                                preason = 4;
                                drop = 1;
                            } else {
                                fcount = 1;
                                drop = vd_drop;
                            }
                        } else if ((hdr.polka.version == 0) && (pr_hit == 1)) {
                            // plain PolKA ending here on a protected route: the header was stripped
                            rcount = 1;
                            if ((pr_enforce == 1) || (ig_md.pot_live == 0)) {
                                drop = 1;
                            }
                        }
                    }
                    default: {
                        if (ig_md.pot_valid == 1) {
                            drop = 1;
                        }
                    }
                }
            }
        }
        if (pcount == 1) {
            pot_port_stats.count(pot_port_idx.get({ pp_slot, preason }));
        }
        if (fcount == 1) {
            pot_prof_stats.count(pot_prof_idx.get({ pf_slot, vd_reason }));
        }
        if (rcount == 1) {
            pot_prot_stats.count(pr_slot);
        }
        if ((drop == 1) || (punt == 1)) {
            ig_md.ipv4_valid = 0;
            ig_md.ipv6_valid = 0;
#ifdef HAVE_MPLS
            ig_md.mpls0_valid = 0;
            ig_md.mpls1_valid = 0;
#endif
        }
        if (drop == 1) {
            ig_dprsr_md.drop_ctl = 1;
        } else if (punt == 1) {
            // 0x88B5 on a port without potport: to the java software path (ADR-0006 section 4)
            ig_md.nexthop_id = CPU_PORT;
        }
    }
#else
    apply {
        if (ig_md.polka_valid == 1) {
            bit<112> ndata = (bit<112>) (hdr.polka.routeid >> 16);
            bit<16> diff = (bit<16>) hdr.polka.routeid;
            bit<16> nres = hash.get(ndata);
            ig_md.polka_next = nres ^ diff;
#ifdef HAVE_MPOLKA
            if (hdr.polka.version != 0) {
                tbl_mpolka.apply();
            } else {
                tbl_polka.apply();
            }
#else
            tbl_polka.apply();
#endif
        }
    }
#endif
}

#endif

#endif // _IG_CTL_POLKA_P4_
