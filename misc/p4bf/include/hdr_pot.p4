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
 * distributed under the License is distributed On an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef _POT_P4_
#define _POT_P4_

#ifdef HAVE_POLKA_POT
/*
 * Proof of transit after the PolKA header, EtherType 0x88B5 (ADR-0001): the common
 * header, then the algorithm body. Both CRC4EVER algorithms (0x01, 0x02) have a 4-byte
 * body, the proof; the parser extracts the body only when the common header says so.
 */
header pot_t {
    bit<4>          version;    // 1
    bit<4>          reserved;   // 0
    bit<8>          alg;
    bit<8>          len;        // body length in bytes
    bit<8>          epoch;
    bit<32>         profile;    // never 0
}

header pot_body_t {
    bit<32>         proof;
}
#endif

#endif // _POT_P4_
