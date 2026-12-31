#!/bin/bash
###############################################################################
# Copyright 2026-present VixESrtr contributors, Apache License 2.0 (see run.sh)
###############################################################################
# Compiles the Tofino 2 proof of transit profile (c-polka-pot-t2.sh: HAVE_MPLS HAVE_POLKA
# HAVE_MPOLKA HAVE_POLKA_POT) for the tof2v shell of misc/pot/p4veth.sh (TC-HET, issue #17),
# into binTmp/tofv/out/tofino2. The Tofino 1 profile has no MPLS, which the TC-HET chain needs.
# Docker only, no sudo. Run it again after any change in misc/p4bf/*.p4 or include/.
# usage: build_tofv.sh
set -e
img=${TOFINO_IMAGE:-fihle/open-p4studio}
top=$(cd "$(dirname "$0")/../.." && pwd)
w=$top/binTmp/tofv
rm -rf "$w"
mkdir -p "$w/out"
rsync -a --exclude __pycache__ "$top/misc/p4bf/" "$w/p4bf/"
cp "$top/tools/tofino-model-test/compile_pot.sh" "$w/"
docker run --rm --network none --memory 3g -v "$w:/w" "$img" bash -c \
  "bash /w/compile_pot.sh tofino2; rc=\$?; chown -R $(id -u):$(id -g) /w; exit \$rc"
rm -rf "$w/p4bf" "$w/compile_pot.sh"
git -C "$top" rev-parse HEAD > "$w/out/commit.txt" 2> /dev/null || echo "${TOFV_COMMIT:-unknown}" > "$w/out/commit.txt"
echo "built $w/out/tofino2 with $(cat "$w/out/tofino2.flags") at $(cat "$w/out/commit.txt")"
