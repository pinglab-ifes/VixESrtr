#!/bin/sh
# PolKA, MPLS and mPolKA with proof of transit (CRC4EVER, issue #17) for Tofino 2: 18 of its
# 20 stages, 2 left. mPolKA next to PoT is coexistence only: PoT never applies to mPolKA
# (ADR-0004), there is no multicast proof of transit.
./c-all.sh -b tofino2 -a t2na -DHAVE_MPLS -DHAVE_POLKA -DHAVE_MPOLKA -DHAVE_POLKA_POT "$@"
