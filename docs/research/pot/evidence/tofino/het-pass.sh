#!/bin/bash
# one TC-HET pass of the Tofino tests (issue #17): p4lang-polkahet26 to 31, the chain
# java - pcap - dpdk - tofino (tofino-model, the Tofino 2 PoT profile) - bmv2 - java
# (misc/pot/genhet.py), every dataplane port captured (P4VETH_PCAP) and checked hop by hop
# against misc/pot/potref.py (misc/pot/pothop.py) and by its counters (pot-expect.py)
#
# usage, as the user that owns the checkout, no sudo (no xsk, no xdp in these tests), with
# the tree built (src/d.sh, cj.sh, cp.sh; misc/forward/c.sh; misc/iface/c.sh), router.json
# compiled (misc/p4bmv2/test/polka/README.md), the images vixesrtr/bmv2-polka-test and
# fihle/open-p4studio, and the Tofino program built (tools/tofino-model-test/build_tofv.sh):
#   docs/research/pot/evidence/tofino/het-pass.sh <pass number>
# every test runs in a new user and network namespace (misc/pot/netns-tester.sh); the two
# containers enter it, no host interface is touched
#
# result: het<n>/ in $HET_OUT (default /home/vixesrtr/pot-work/het-tof); one directory per
# test with the tester log, the counters (.pot), the java end captures, the captures of every
# dataplane port and the logs of both P4 dataplanes; env.txt, pot-expect.txt, pothop.txt,
# hops.csv and SHA256SUMS at the top
n=${1:?usage: $0 <pass number>}
repo=$(cd "$(dirname "$0")/../../../../.." && pwd)
R=${HET_OUT:-/home/vixesrtr/pot-work/het-tof}/het$n
rm -rf "$R"; mkdir -p "$R"
cd "$repo" || exit 1
{
  echo "commit $(git rev-parse HEAD 2> /dev/null || echo "${HET_COMMIT:-unknown}")"
  echo "tree changes: $(git status --short --untracked-files=no 2> /dev/null | wc -l)"
  echo "tofino program: $(cat binTmp/tofv/out/commit.txt) flags $(cat binTmp/tofv/out/tofino2.flags)"
  echo "tofino program sha256 $(sha256sum binTmp/tofv/out/tofino2/pipe/tofino2.bin | cut -d' ' -f1)"
  echo "router.json sha256 $(sha256sum misc/p4bmv2/router.json | cut -d' ' -f1)"
  for i in fihle/open-p4studio vixesrtr/bmv2-polka-test; do echo "image $i $(docker image inspect $i --format '{{.Id}}')"; done
  uname -srvm
  echo "dpdk $(pkg-config --modversion libdpdk)"
  tcpdump --version 2>&1 | head -1
  java -version 2>&1 | head -1
  grep -E "HugePages_(Total|Free)" /proc/meminfo
  echo "user $(id -un), not root"
  date -u
} > "$R/env.txt"
cd src || exit 1
for t in p4lang-polkahet26 p4lang-polkahet27 p4lang-polkahet28 p4lang-polkahet29 p4lang-polkahet30 p4lang-polkahet31; do
  mkdir -p "$R/$t"
  rm -f ../binTmp/$t*
  # bf_switchd binds thrift 9090 and has no option for it: bmv2 takes 9091 (misc/pot/p4veth.sh)
  P4VETH_BMV2_THRIFT=9091 P4VETH_PCAP="$R/$t" P4VETH_RESTART=3 ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester $t other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-bmv2.ini other p4lang-tofino2.ini retry 3 < <(sleep 86400 2>/dev/null) > "$R/$t/tester.log" 2>&1
  kill $! 2>/dev/null
  cp ../binTmp/$t-r1-eth1.pcap ../binTmp/$t-r10-eth1.pcap ../binTmp/$t.pot "$R/$t/" 2>/dev/null
  ../.github/scripts/tester-result.sh "$R/$t/tester.log" > "$R/$t/result.txt" 2>&1
  echo "[$n] $t: $(grep -ahE 'summary:' "$R/$t/tester.log" | tail -1 | sed -E 's/.*(on [0-9]+ cases, [0-9]+ failed).*/\1/'); images: $(grep -aoE 'found 1 images for features [a-z0-9]+ polka' "$R/$t/tester.log" | awk '{print $6}' | sort | tr '\n' ' ')"
done
python3 ../.github/scripts/pot-expect.py --pot "$R"/p4lang-polkahet*/*.pot > "$R/pot-expect.txt" 2>&1
python3 ../misc/pot/pothop.py --csv "$R/hops.csv" "$R"/p4lang-polkahet* > "$R/pothop.txt" 2>&1
(cd "$R" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
echo "[$n] finished in $R: $(tail -1 "$R/pot-expect.txt"); $(tail -1 "$R/pothop.txt")"
