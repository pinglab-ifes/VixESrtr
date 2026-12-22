#!/bin/bash
# ADR-0008 phase 2, requirement 4: ordinary mpls and segment routing still work with label
# steering in the router; java reference, no dataplane, no root needed
#
# usage, as the user that owns the checkout, with the tree built: regress.sh <output dir> [parallel]
#
# runs every mpls-* self-test (ldp, segment routing, te, pseudowires, bier, nsh, polka, pot...)
# and the routing self-tests of lsrp, isis, ospf, pvrp and bgp that use segment routing; a
# test that fails is run again alone with the jar of the base commit (rtr-base.jar of
# compat.sh in the same output dir, if present) to tell a failure of this change from one
# that was there before
set -e
out=$1
par=${2:-4}
repo=$(cd "$(dirname "$0")/../../../../.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$repo/src"
git -C "$repo" rev-parse HEAD > "$out/head.txt"
run() {
  # $1 log name, $2 prefix, $3 discard regex
  java -Xmx2048m -jar "${jar:-rtr.jar}" test tester "$2" ${3:+discard "$3"} parallel "$par" retry 3 < <(sleep 86400 2>/dev/null) > "$out/$1.log" 2>&1 || true
  kill $! 2>/dev/null || true
  echo "$1: $(grep -ahE 'summary:' "$out/$1.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/')"
}
{
  run mpls mpls-
  for f in rout-lsrp rout-isis rout-ospf rout-pvrp rout-bgp; do
    # keep the tests of the family that configure segment routing
    skip=$(cd ../cfg && grep -L segrout $f*.tst | sed 's/\.tst$//' | paste -sd'|' -)
    run "$f-sr" "$f" "${skip:+($skip)\\.tst}"
  done
} | tee "$out/runs.txt"
grep -ahE '^ - failed: ' "$out"/*.log | sed -E 's/^ - failed: ([^ ]+)\.tst.*/\1/' | sort -u > "$out/failed.txt" || true
: > "$out/failed-base.txt"
if [ -s "$out/failed.txt" ] && [ -f "$out/rtr-base.jar" ]; then
  while read -r t; do
    jar=$out/rtr-base.jar
    java -Xmx2048m -jar "$jar" test tester "$t" discard "^(?!$t\\.tst).*" retry 3 < <(sleep 86400 2>/dev/null) > "$out/base-$t.log" 2>&1 || true
    kill $! 2>/dev/null || true
    echo "$t with the base jar: $(grep -ahE 'summary:' "$out/base-$t.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/')"
  done < "$out/failed.txt" | tee "$out/failed-base.txt"
fi
(cd "$out" && find . -type f ! -name SHA256SUMS ! -name '*.jar' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
