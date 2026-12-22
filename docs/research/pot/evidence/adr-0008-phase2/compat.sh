#!/bin/bash
# ADR-0008 phase 2, requirement 5: without proof of transit configured, the messages a
# controller sends to its dataplane are the same with and without label steering
#
# usage, as the user that owns the checkout, with the tree built (src/cj.sh, cp.sh;
# misc/forward/c.sh; misc/iface/c.sh): compat.sh <base commit> <output dir> [test...]
#
# builds the base commit in a git worktree, then runs each test (p4lang tests without pot:
# mpls with ldp, segment routing te, polka and mpolka) three times with one dataplane, p4emu
# over libpcap, behind misc/pot/p4rec.py, which records every line the controller sends:
# base, base again (how much two runs of the same jar differ) and this tree; then
# misc/pot/p4cmp.py compares base with base and base with this tree. Runs in a network
# namespace (misc/pot/netns-tester.sh), no root needed
set -e
base=$1
out=$2
shift 2
tests=${*:-p4lang-rout003 p4lang-rout004 p4lang-rout131 p4lang-rout132 p4lang-rout180 p4lang-rout182 p4lang-rout184}
repo=$(cd "$(dirname "$0")/../../../../.." && pwd)
mkdir -p "$out/cfg"
out=$(cd "$out" && pwd)
if [ ! -f "$out/rtr-base.jar" ]; then
  wt=$out/base-tree
  rm -rf "$wt"
  git -C "$repo" worktree add -f --detach "$wt" "$base" > /dev/null
  (cd "$wt/src" && mkdir -p ../binOut && ./cj.sh > /dev/null && ./cp.sh > /dev/null)
  cp "$wt/src/rtr.jar" "$out/rtr-base.jar"
  git -C "$repo" worktree remove --force "$wt"
fi
git -C "$repo" rev-parse "$base" > "$out/base.txt"
git -C "$repo" rev-parse HEAD > "$out/head.txt"
git -C "$repo" status --porcelain --untracked-files=no | wc -l > "$out/head-changes.txt"
sed -e 's|^\.\./misc/pot/p4veth.sh pcap 127.0.0.1 \$cp\$ |python3 -I ../misc/pot/p4rec.py 127.0.0.1 $cp$ ../misc/pot/p4veth.sh pcap 127.0.0.1 @P@ |' \
  "$repo/cfg/p4lang-pcap.ini" > "$out/cfg/p4lang-rec.ini"
grep -q p4rec "$out/cfg/p4lang-rec.ini"
cd "$repo/src"
for t in $tests; do
  cp "../cfg/$t.tst" "$out/cfg/"
  for run in base base2 head; do
    jar=rtr.jar
    [ "$run" = head ] || jar=$out/rtr-base.jar
    rm -f "$out/$t-$run.txt"
    P4REC="$out/$t-$run.txt" ../misc/pot/netns-tester.sh java -Xmx1024m -jar "$jar" test tester "$t" path "$out/cfg/" other p4lang-rec.ini retry 1 < <(sleep 86400 2>/dev/null) > "$out/$t-$run.log" 2>&1 || true
    kill $! 2>/dev/null || true
    echo "$t $run: $(grep -ahE 'summary:' "$out/$t-$run.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/'), $(wc -l < "$out/$t-$run.txt") lines recorded"
  done
done | tee "$out/runs.txt"
: > "$out/compare.txt"
for t in $tests; do
  for pair in "base base2" "base head"; do
    set -- $pair
    echo "== $t: $1 vs $2" >> "$out/compare.txt"
    python3 ../misc/pot/p4cmp.py "$out/$t-$1.txt" "$out/$t-$2.txt" >> "$out/compare.txt" 2>&1 && echo "ok $t $1 vs $2" || echo "DIFF $t $1 vs $2"
  done
done | tee "$out/summary.txt"
(cd "$out" && find . -type f ! -name SHA256SUMS ! -name '*.jar' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
