/*
 * Copyright 2026-present VixESrtr contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef _IG_CTL_POT_P4_
#define _IG_CTL_POT_P4_

#ifdef HAVE_POLKA_POT

/*
 * Controller lease of the proof of transit state (ADR-0006 section 12.3), issue #17.
 *
 * The ASIC keeps its tables when bf_forwarder.py or bf_switchd dies, so PoT entries could
 * stay active without a control process. On BMv2 the controller writes a deadline in the
 * switch clock; here the controller cannot read the global timestamp, so the deadline is
 * anchored by the dataplane itself:
 *  - pot_seq is written by the controller every second with a new nonzero number, and
 *    with 0 to close PoT at once (shutdown, startup);
 *  - pot_anchor holds the last number seen and a deadline. The first packet after the
 *    number changes sets deadline = now + POT_LEASE_TICKS; any packet then compares.
 *    Time is global_tstamp[47:16], units of 65.536 us (POT_LEASE_TICKS = 3 s).
 * PoT is live when pot_seq is nonzero and 0 < deadline - now < 2^16 ticks (4.3 s). The
 * upper bound keeps a deadline that wrapped (the 48-bit timestamp wraps every 78 h)
 * from looking current, except in one 4.3 s window per wrap. A pipeline load starts with both registers at 0: no lease.
 * Once the lease runs out, every PoT path fails closed (ig_ctl_polka, ig_ctl).
 */

#define POT_LEASE_TICKS 32w45776

struct pot_anchor_t {
    bit<32> seq;
    bit<32> deadline;
}

control IngressControlPotLease(inout ingress_metadata_t ig_md,
                               in ingress_intrinsic_metadata_from_parser_t ig_prsr_md)
{

    Register<bit<32>, bit<1>>(1, 0) pot_seq;
    RegisterAction<bit<32>, bit<1>, bit<32>>(pot_seq) seq_read = {
        void apply(inout bit<32> value, out bit<32> rv) {
            rv = value;
        }
    };

    Register<pot_anchor_t, bit<1>>(1, {0, 0}) pot_anchor;
    bit<32> seq = 0;
    bit<32> now = 0;
    RegisterAction<pot_anchor_t, bit<1>, bit<32>>(pot_anchor) anchor = {
        void apply(inout pot_anchor_t value, out bit<32> rv) {
            if (value.seq != seq) {
                value.seq = seq;
                value.deadline = now + POT_LEASE_TICKS;
            }
            rv = value.deadline;
        }
    };

    apply {
        now = ig_prsr_md.global_tstamp[47:16];
        seq = seq_read.execute(0);
        // the stateful ALU of a two-field register cannot subtract into its output: the
        // deadline comes out, the remaining time is computed here
        bit<32> left = anchor.execute(0) - now;
        // left <= POT_LEASE_TICKS as a 32-bit range does not build as a gateway (bf-p4c
        // 9.x internal error), so the bound is left < 2^16 ticks (4.3 s): same purpose
        if ((seq != 0) && (left != 0) && (left[31:16] == 0)) {
            ig_md.pot_live = 1;
        } else {
            ig_md.pot_live = 0;
        }
    }
}

#endif

#endif // _IG_CTL_POT_P4_
