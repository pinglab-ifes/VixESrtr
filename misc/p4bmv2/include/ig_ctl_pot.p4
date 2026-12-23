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

/*
 * Controller lease of the proof of transit state (ADR-0006 section 12.3).
 *
 * BMv2 keeps its tables when forwarder.py dies, so the PoT entries could stay active
 * without a control process. pot_lease holds a deadline in the switch's own clock
 * (microseconds since the switch started, the clock of ingress_global_timestamp).
 * forwarder.py reads that clock over Thrift (get_time_elapsed_us) and writes
 * now + lease every second. A pipeline load starts at 0, so PoT is not live until the
 * first write. Once the deadline passes, every PoT path fails closed (ig_ctl_polka,
 * ig_ctl): 0x88B5 frames and potroute traffic are dropped, plain PolKA on a protected
 * route is dropped whatever the policy. Nothing else depends on the lease.
 */
control IngressControlPotLease(inout headers hdr,
                               inout ingress_metadata_t ig_md,
                               inout standard_metadata_t ig_intr_md) {

    register<bit<48>>(1) pot_lease;

    apply {
        bit<48> deadline;
        pot_lease.read(deadline, 0);
        if (ig_intr_md.ingress_global_timestamp < deadline) {
            ig_md.pot_live = 1;
        } else {
            ig_md.pot_live = 0;
        }
    }
}

#endif // _IG_CTL_POT_P4_
