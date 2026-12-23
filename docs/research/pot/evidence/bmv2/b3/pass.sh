#!/bin/sh
# one full B3 pass on the testbed VM (issue #61): freeRtr p4lang proof of transit tests end to end
# on BMv2 in Containerlab (misc/p4bmv2/test/polka/e2e/run_pot_e2e.sh), every case in a fresh lab
#
# usage, as a user in the groups docker and clab_admins (no sudo), with the tree built
# (src/d.sh, cj.sh, cp.sh) and router.json compiled in misc/p4bmv2:  ./pass.sh <pass number>
# containerlab creates its own bridge and veths; the management interface is not touched
#
# result: $B3_OUT/run<n> (default /home/vixesrtr/pot-work/bmv2/b3/run<n>): run_pot_e2e.sh's
# directory per case, env.txt, summary.txt, SHA256SUMS; then text/ with the text results only
# (for the repository) and run<n>.tar.xz with everything, captures included
set -u
n=${1:?usage: $0 <pass number>}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../../.." && pwd)
R=${B3_OUT:-/home/vixesrtr/pot-work/bmv2/b3}/run$n
rm -rf "$R"; mkdir -p "$(dirname "$R")"
cases="p4lang-polkapot01:crc32c:pot:res p4lang-polkapot02:crc32c:pot:res p4lang-polkapot02:crc32c+t6:pot
p4lang-polkapot03:crc32c:pot p4lang-polkapot01:rb:pot:res p4lang-polkapot02:rb+t6:pot:res p4lang-polkapot03:rb:pot
p4lang-rout180:-:pot:res p4lang-rout181:-:pot p4lang-rout180:-:nopot:obs p4lang-rout181:-:nopot
p4lang-polkapot01:crc32c:nopot p4lang-polkapot02:crc32c:nopot p4lang-polkapot03:crc32c:nopot"
rc=0
sh "$repo/misc/p4bmv2/test/polka/e2e/run_pot_e2e.sh" "$R" $cases || rc=1
# the text results: everything but the captures and the lab configurations
T="$R/text"
mkdir -p "$T"
cp "$R/env.txt" "$R/summary.txt" "$T/"
for d in "$R"/p4lang-*/; do
  c=$(basename "$d"); mkdir -p "$T/$c"
  for f in script.log pot-expect.txt pote2e.txt resilience.log evidence.txt events.log marks.txt test.tst \
      outcomes.txt baseline-diff.txt "$d"/*.pot; do
    f=$(basename "$f"); [ -e "$d/$f" ] && cp "$d/$f" "$T/$c/"
  done
done
(cd "$T" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
tar -C "$(dirname "$R")" -cJf "$(dirname "$R")/run$n.tar.xz" "run$n"
echo "pass $n: $(grep -c ' PASS ' "$R/summary.txt") passed, $(grep -c ' FAIL ' "$R/summary.txt") failed"
exit $rc
