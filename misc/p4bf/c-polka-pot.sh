#!/bin/sh
# PolKA with proof of transit (CRC4EVER, issue #17) for Tofino 1: the only PoT profile that
# fits its 12 stages (all 12 used). Also builds for Tofino 2 with: -b tofino2 -a t2na
./c-all.sh -DHAVE_POLKA -DHAVE_POLKA_POT "$@"
