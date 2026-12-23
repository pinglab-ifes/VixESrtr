#!/bin/bash
###############################################################################
# Copyright 2026-present VixESrtr contributors, Apache License 2.0 (see run.sh)
###############################################################################
# Proof of transit (CRC4EVER) on tofino-model, issue #17, T2: compiles the PoT profile of the
# target and runs test_pot_tofino.py against it, on this host (docker, no sudo).
# usage: run_pot.sh <tofino|tofino2> <work dir> [flags]
# debugging: POT_ONLY=<regex> runs only those golden vectors; POT_JUMP=R runs A, then R; POT_MODEL_LOG="--log-dir /w/mlog" logs every packet
# The host needs >= 196 free 2M huge pages (sysctl vm.nr_hugepages=256).
set -e
target=${1:-tofino}
dir=${2:?work dir}
shift 2 || true
img=${TOFINO_IMAGE:-fihle/open-p4studio}
top=$(cd "$(dirname "$0")/../.." && pwd)
rm -rf "$dir"
mkdir -p "$dir/out" "$dir/potref"
rsync -a --exclude __pycache__ "$top/misc/p4bf/" "$dir/p4bf/"
rsync -a "$top/tools/tofino-model-test/" "$dir/"
cp "$top/misc/forward/pot_vectors_crc4ever.txt" "$dir/"
cp "$top/misc/pot/potref.py" "$dir/potref/"
cd "$dir"
docker run --rm --network none --memory 3g -v "$PWD:/w" "$img" bash /w/compile_pot.sh "$target" "$@"
# SYS_ADMIN: bf_switchd reads /proc/self/pagemap for the DMA addresses
timeout 3600 docker run --rm --name vixesrtr-tofino-pot --network none --memory 3g --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --cap-add IPC_LOCK --ulimit memlock=-1 -e POT_ONLY -e POT_MODEL_LOG -e POT_JUMP -v /dev/hugepages:/dev/hugepages -v "$PWD:/w" "$img" bash /w/inside_pot.sh "$target" \
  | tee "$dir/test_pot.txt"
