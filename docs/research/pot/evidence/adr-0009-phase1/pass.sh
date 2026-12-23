#!/bin/bash
# ADR-0009 phase 1 (reproduction): one pass of every test of the phase that runs without root,
# with its evidence. Run from the repository root, after src/rtr.jar and binTmp/p4udp.bin are
# built (src: ./cj.sh && ./cp.sh; misc/forward: ./c.sh):
#   docs/research/pot/evidence/adr-0009-phase1/pass.sh OUT
# PASS_COMMIT names the commit in env.txt when the tree is not a git checkout.
# OUT gets, per test, the tester log, the .pot file, the captures and the engine's own log (every
# command it received), then env.txt, summary.txt and SHA256SUMS. BMv2 (test_pot.py section H,
# misc/p4bmv2/test/polka/run_pot.sh) and the end to end BMv2 run (run_pot_e2e.sh, which needs
# containerlab) are run apart; see the README.
#
#   mpls-polkapot16      test 1 on java: covering route, pot tunnels shut, delivered as plain ip
#   p4lang-polkapot04    test 1 on p4udp, same
#   control-nocover      p4lang-polkapot04 without the covering routes (derived here): the same
#                        window drops, so the covering route is what carries the traffic
#   p4lang-potreconn01   test 3 on p4udp: controller reconnection with the covering routes
#   side-stale-polroute  the covering routes configured from the start (derived here): the
#                        legacy tunnel tun21 is exported with the first hop of r3 and stays so
#   ownership            test 5 on p4udp (misc/pot/ownership.py)
set -u
out=$(cd "$(dirname "${1:?usage: pass.sh OUT}")" && pwd)/$(basename "$1")
root=$(pwd)
test -s src/rtr.jar && test -x binTmp/p4udp.bin || { echo "build src/rtr.jar and binTmp/p4udp.bin first"; exit 2; }
mkdir -p "$out"
derived="cfg/p4lang-adr9ctl01.tst cfg/p4lang-adr9side01.tst"
trap 'cd "$root"; rm -f $derived' EXIT

{
  echo "date $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
  echo "commit ${PASS_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
  echo "host $(uname -srm)"
  java -version 2>&1 | head -1
  echo "p4udp.bin $(sha256sum binTmp/p4udp.bin | cut -c1-16)"
} > "$out/env.txt"

# the control: no covering route; the window with the tunnels shut must drop (tping 0) and no
# plain frame to the protected prefixes may reach r3
sed -e '/^r1 send ipv4 route v1 2\.2\.2\.0 /d' -e '/^r1 send ipv6 route v1 4321:: ffff:: /d' \
    -e 's/p4lang-polkapot04/p4lang-adr9ctl01/g' \
    -e 's/^\(! mplscheck .* type=\(0800\|86dd\) .*\) min=5$/\1 min=0 max=0/' \
    -e '/^description /s/.*/description p4lang: ADR-0009 phase 1 control, p4lang-polkapot04 without the covering routes/' \
    cfg/p4lang-polkapot04.tst | awk '
      /^r1 output show polka pot install \| exclude down$/ {down=1}
      down && /^r4 tping 100 10 (2\.2\.2\.203|4321::203) / {sub(/tping 100 10/, "tping 0 3")}
      /^r3 output show polka pot counters \| exclude down$/ {down=0}
      {print}' > cfg/p4lang-adr9ctl01.tst

# the side finding: the covering routes in r1's configuration from the start, only the gate
python3 - <<'EOF'
s = open("cfg/p4lang-polkapot04.tst").read()
cover = "ipv4 route v1 2.2.2.0 255.255.255.0 1.1.1.2\nipv6 route v1 4321:: ffff:: 1234:1::2\n"
a = "ipv6 route v1 4321::204 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::2\n"
assert s.count(a) == 1
s = s.replace(a, a + cover, 1)
s = s.replace("p4lang-polkapot04", "p4lang-adr9side01")
s = s.replace(s[:s.index("\n")], "description p4lang: ADR-0009 phase 1 side finding, covering routes configured from the start")
body = s[:s.index("\nr3 pcap eth1")]
body += """
r3 pcap eth1 ../binTmp/p4lang-adr9side01-r3-eth1.pcap
r4 pcap eth1 ../binTmp/p4lang-adr9side01-r4-eth1.pcap
r1 tping 100 10 2.2.2.103 vrf v1 sou lo0
r1 tping 100 10 2.2.2.104 vrf v1 sou lo0
r4 tping 100 10 2.2.2.101 vrf v1 sou lo0
sleep 10000
r1 tping 100 5 2.2.2.204 vrf v1 sou lo1
r3 tping 0 5 2.2.2.204 vrf v1 sou lo1
r4 tping 0 5 2.2.2.203 vrf v1 sou lo1
r1 output show ipv4 route v1
output ../binTmp/p4lang-adr9side01.pot
<!>show:0
!
"""
body = "\n".join(l for l in body.split("\n") if not l.startswith("! mplscheck"))
open("cfg/p4lang-adr9side01.tst", "w").write(body)
EOF

cd src
fails=0
run() {   # run <test> <ini or -> <tag>
  local t=$1 ini=$2 tag=$3
  rm -f ../binTmp/$t.pot ../binTmp/$t-*.pcap ../binTmp/$t-engine.log
  local o=(); [ "$ini" != "-" ] && o=(other "$ini")
  RESPAWN_LOG=$root/binTmp/$t-engine.log \
    timeout 1500 java -Xmx1024m -jar rtr.jar test tester $t "${o[@]}" retry 1 < <(exec sleep 86400 2>/dev/null) > "$out/$tag-tester.log" 2>&1
  pkill -u "$(id -u)" -f '^sleep 86400$' 2>/dev/null
  local sum; sum=$(grep -a 'summary:' "$out/$tag-tester.log" | tail -1 | sed 's/.*summary: //')
  mkdir -p "$out/$tag"
  cp ../binTmp/$t.pot ../binTmp/$t-*.pcap ../binTmp/$t-engine.log "$out/$tag/" 2>/dev/null
  echo "$tag: $sum" >> "$out/summary.txt"
  echo "$sum" | grep -q ' 0 failed' || fails=$((fails + 1))
}
check() {   # check <test> <tag>: pot-expect and mplscheck, when the test has them
  local t=$1 tag=$2
  if grep -q '^output ../binTmp/.*\.pot' ../cfg/$t.tst && grep -q '^pot-expect' ../cfg/$t.tst; then
    python3 ../.github/scripts/pot-expect.py --base . ../cfg/$t.tst > "$out/$tag/pot-expect.txt" 2>&1 || fails=$((fails + 1))
    echo "$tag pot-expect: $(tail -1 "$out/$tag/pot-expect.txt")" >> "$out/summary.txt"
  fi
  if grep -q '^! mplscheck' ../cfg/$t.tst; then
    python3 ../misc/pot/mplscheck.py --base . ../cfg/$t.tst > "$out/$tag/mplscheck.txt" 2>&1 || fails=$((fails + 1))
    echo "$tag mplscheck: $(tail -1 "$out/$tag/mplscheck.txt")" >> "$out/summary.txt"
  fi
}
: > "$out/summary.txt"
run mpls-polkapot16 - java-test1;               check mpls-polkapot16 java-test1
run p4lang-polkapot04 p4lang5r.ini p4udp-test1; check p4lang-polkapot04 p4udp-test1
run p4lang-adr9ctl01 p4lang5r.ini control-nocover; check p4lang-adr9ctl01 control-nocover
run p4lang-potreconn01 p4lang5r.ini p4udp-test3; check p4lang-potreconn01 p4udp-test3
run p4lang-adr9side01 p4lang5r.ini side-stale-polroute
cp ../cfg/p4lang-adr9ctl01.tst ../cfg/p4lang-adr9side01.tst "$out/"
mkdir -p "$out/p4udp-test5"
python3 -I ../misc/pot/ownership.py ../binTmp/p4udp.bin "$out/p4udp-test5/engine.log" > "$out/p4udp-test5/ownership.txt" 2>&1 || fails=$((fails + 1))
echo "p4udp-test5: $(grep RESULT "$out/p4udp-test5/ownership.txt")" >> "$out/summary.txt"

# the messages that matter, from the engines' own logs
{
  echo "== p4udp-test1: the protected keys and the covering routes, in the order the engine got them"
  grep -a -E "rx: '(potroute4|potroute6|route4|route6|myaddr4|myaddr6)' '(add|del)' '(2\.2\.2\.(0|203)|4321::(203)?|[0-9]+)' " "$out/p4udp-test1/p4lang-polkapot04-engine.log" \
    | grep -E "2\.2\.2\.(0|203)'|4321::(203)?'" | cut -c1-110
  echo "== p4udp-test3: after the reconnection (respawn: start 1)"
  awk '/respawn: start 1/{on=1} on' "$out/p4udp-test3/p4lang-potreconn01-engine.log" \
    | grep -a -E "respawn|rx: '(potroute4|potroute6|route4|route6|myaddr4|myaddr6)' '(add|del)' '(2\.2\.2\.(0|203)|4321::(203)?)'" | cut -c1-110
  echo "== side-stale-polroute: the legacy tunnel routes and the covering routes"
  grep -a -E "rx: '(polroute4|polroute6|route4|route6)' '(add|mod|del)'" "$out/side-stale-polroute/p4lang-adr9side01-engine.log" | cut -c1-130
} > "$out/messages.txt"

cd "$out" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS
cat "$out/summary.txt"
echo "pass: $fails failed"
exit $((fails > 0))
