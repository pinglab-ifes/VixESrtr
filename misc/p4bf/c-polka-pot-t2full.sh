#!/bin/sh
# experimental: the whole c-polka.sh profile with proof of transit (issue #17), Tofino 2 only.
# It uses all 20 stages: no headroom, any later feature needs a stage given back. Tofino 1
# cannot fit it (17 stages needed).
./c-all.sh -b tofino2 -a t2na -DHAVE_MPLS -DHAVE_POLKA -DHAVE_MPOLKA -DHAVE_NSH -DHAVE_LOCONN -DHAVE_POLKA_POT "$@"
