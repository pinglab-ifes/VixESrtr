#!/bin/bash
# run the dataplane mtu probe (issue #34) over one tester profile and print the results
# usage, from the repository root after building: misc/pot/mtu/run.sh <p4lang5|p4lang-pcap|p4lang-dpdk|p4lang-xsk|p4lang-xdp> (xsk and xdp with sudo)
# the pcap, dpdk, xsk and xdp profiles run the tester in a network namespace (misc/pot/netns-tester.sh)
set -e
ini=$1
root=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cp "$root/misc/pot/mtu/dpmtuprobe.tst" "$root/cfg/$ini.ini" "$work/"
cd "$root/src"
wrap=""
[ "$ini" != p4lang5 ] && wrap="../misc/pot/netns-tester.sh"
$wrap bash -c "java -Xmx1024m -jar rtr.jar test tester dpmtuprobe path $work/ other $ini.ini retry 1 < <(sleep 900)" > "$work/tester.log" 2>&1 || true
echo "$ini: $(grep -aE '^ \* .*dpmtuprobe.tst;' "$work/tester.log" | cut -d';' -f3)"
for r in 4 5; do
  tr '\r' '\n' < "../binTmp/0r$r-log.con" | grep -a '^rx:pinging [0-9a-f:.]*2[0-9][0-9],.*len=1[0-9][0-9][0-9]\|^rx:result=' | sed -n '/len=1/,$p' \
    | sed -E "s/.*pinging ([0-9a-f:.]+),.*len=([0-9]+).*/r$r to \1 size \2/; s/.*result=([0-9.]+%).*err=([0-9/]+).*/ \1 \2/" | paste -d' ' - - | uniq
done
