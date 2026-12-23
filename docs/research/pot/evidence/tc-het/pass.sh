#!/bin/bash
# one full TC-HET pass on the testbed VM: p4lang-polkahet*, java, pcap, dpdk, xsk and xdp in
# one chain (misc/pot/genhet.py; polkahet20-25 with bmv2 in place of xsk: router.json compiled and
# the image vixesrtr/bmv2-polka-test built, see misc/p4bmv2/test/polka/README.md), every dataplane port captured (P4VETH_PCAP) and checked hop by
# hop against misc/pot/potref.py (misc/pot/pothop.py); polkahet26-31 with tofino-model (Tofino
# 2 profile, tools/tofino-model-test/build_tofv.sh run before) and bmv2 in place of xsk and xdp
#
# usage, as the user that owns the checkout, with the tree built (src/d.sh, cj.sh, cp.sh;
# misc/forward/c.sh; misc/iface/c.sh):  sudo ./pass.sh <pass number>
# root because p4xsk and p4xdp load xdp programs; every test runs in a new network namespace
# (misc/pot/netns-tester.sh), so no host interface is touched, the management one included
#
# result: run<n>/ next to this script, or in $HET_OUT; one directory per test with the tester
# log, the counters (.pot), the java end captures and the captures of every dataplane port;
# env.txt, pot-expect.txt, pothop.txt, hops.csv and SHA256SUMS at the top
[ "$(id -u)" = 0 ] && [ -n "$SUDO_UID" ] || { echo "run it with sudo"; exit 1; }
n=${1:?usage: sudo $0 <pass number>}
repo=${HET_REPO:-/home/vixesrtr/VixESrtr}
R=${HET_OUT:-/home/vixesrtr/pot-work/het}/run$n
rm -rf "$R"; mkdir -p "$R"
cd "$repo" || exit 1
{
  echo "commit $(git -c safe.directory="*" rev-parse HEAD)"
  echo "tree changes: $(git -c safe.directory="*" status --short --untracked-files=no | wc -l)"
  uname -srvm
  echo "dpdk $(pkg-config --modversion libdpdk) libbpf $(pkg-config --modversion libbpf) libxdp $(pkg-config --modversion libxdp)"
  tcpdump --version 2>&1 | head -1
  java -version 2>&1 | head -1
  grep -E "HugePages_(Total|Free)" /proc/meminfo
  echo "kernel.unprivileged_bpf_disabled=$(sysctl -n kernel.unprivileged_bpf_disabled)"
  date -u
} > "$R/env.txt"
cd src || exit 1
tests=$(cd ../cfg && ls p4lang-polkahet*.tst | sed 's/\.tst$//')
for t in $tests; do
  mkdir -p "$R/$t"
  rm -f ../binTmp/$t*
  # bf_switchd binds thrift 9090 and has no option for it: bmv2 takes 9091 (misc/pot/p4veth.sh)
  P4VETH_BMV2_THRIFT=9091 P4VETH_PCAP="$R/$t" P4VETH_RESTART=3 ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester $t other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-xsk.ini other p4lang-xdp.ini other p4lang-bmv2.ini other p4lang-tofino2.ini retry 3 < <(sleep 86400 2>/dev/null) > "$R/$t/tester.log" 2>&1
  kill $! 2>/dev/null
  cp ../binTmp/$t-r1-eth1.pcap ../binTmp/$t-r10-eth1.pcap ../binTmp/$t.pot "$R/$t/" 2>/dev/null
  ../.github/scripts/tester-result.sh "$R/$t/tester.log" > "$R/$t/result.txt" 2>&1
  echo "[$n] $t: $(grep -ahE 'summary:' "$R/$t/tester.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/'); images: $(grep -aoE 'found 1 images for features [a-z0-9]+ polka' "$R/$t/tester.log" | awk '{print $6}' | sort | tr '\n' ' ')"
done
# the java label steering tests of ADR-0008 (no dataplane, no root needed); at c82402e982 (phase 1)
# only mpls-polkapot11, which asserted the bypass then
javas="mpls-polkapot11 mpls-polkapot12 mpls-polkapot13 mpls-polkapot14 mpls-polkapot15"
for t in $javas; do
  mkdir -p "$R/$t"
  rm -f ../binTmp/$t*
  java -Xmx1024m -jar rtr.jar test tester $t retry 3 < <(sleep 86400 2>/dev/null) > "$R/$t/tester.log" 2>&1
  kill $! 2>/dev/null
  cp ../binTmp/$t*.pcap ../binTmp/$t.pot "$R/$t/" 2>/dev/null
  ../.github/scripts/tester-result.sh "$R/$t/tester.log" > "$R/$t/result.txt" 2>&1
  echo "[$n] $t: $(grep -ahE 'summary:' "$R/$t/tester.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/')"
done
python3 ../misc/pot/mplscheck.py --base . $(for t in $javas; do echo ../cfg/$t.tst; done) > "$R/mplscheck.txt" 2>&1
python3 ../.github/scripts/pot-expect.py --pot "$R"/p4lang-polkahet*/*.pot "$R"/mpls-polkapot*/*.pot > "$R/pot-expect.txt" 2>&1
python3 ../misc/pot/pothop.py --csv "$R/hops.csv" "$R"/p4lang-polkahet* > "$R/pothop.txt" 2>&1
(cd "$R" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
chown -R "$SUDO_UID:$SUDO_GID" "$R"
echo "[$n] finished in $R:"
echo "  passed: $(cat "$R"/*/tester.log | grep -aoE ';(p4lang-polkahet[0-9]+|mpls-polkapot1[1-5])\.tst;success;' | sort -u | wc -l) of $(($(echo $tests $javas | wc -w)))"
grep -E "^pot counters" "$R/pot-expect.txt" | sed 's/^/  /'
grep -E "^hop by hop|^FAIL" "$R/pothop.txt" | sed 's/^/  /'
grep -E "^mpls checks" "$R/mplscheck.txt" | sed 's/^/  /'
echo "  expected bypasses reproduced: $(grep -c '^expected bypass reproduced' "$R/pothop.txt")"
