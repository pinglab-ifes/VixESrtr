#!/bin/bash
# one full p4xsk (AF_XDP) validation pass; run with sudo: sudo ~/pot-work/xsk/run.sh <n>
# everything runs inside a fresh network namespace (misc/pot/netns-tester.sh); no host interface is touched
[ "$(id -u)" = 0 ] && [ -n "$SUDO_UID" ] || { echo "run it with sudo"; exit 1; }
n=${1:?usage: sudo $0 <pass number>}
R=/home/vixesrtr/pot-work/xsk/run$n; rm -rf "$R"; mkdir -p "$R"
cd /home/vixesrtr/VixESrtr
{ echo "commit $(git -c safe.directory='*' rev-parse HEAD)"; uname -r; echo "libxdp $(pkg-config --modversion libxdp) libbpf $(pkg-config --modversion libbpf)"; date -u; } > "$R/env.txt"
./binTmp/p4potvec.bin misc/forward/pot_vectors_crc4ever.txt > "$R/p4potvec.txt" 2>&1
echo "[$n] dataplane start check..."
misc/pot/netns-tester.sh /home/vixesrtr/pot-work/xsk/smoke.sh > "$R/startup.txt" 2>&1
cd src
rm -f ../binTmp/*.pot ../binTmp/*.pcap
echo "[$n] legacy PolKA rout180-185..."
../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-rout18 other p4lang-xsk.ini discard 'p4lang-rout18[6-9]\.tst' retry 3 < <(sleep 86400) > "$R/tester-rout18.log" 2>&1
../.github/scripts/tester-result.sh "$R/tester-rout18.log" > "$R/result-rout18.txt" 2>&1
echo "[$n] proof of transit polkapot01-03..."
../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xsk.ini retry 3 < <(sleep 86400) > "$R/tester-pot.log" 2>&1
../.github/scripts/tester-result.sh "$R/tester-pot.log" > "$R/result-pot.txt" 2>&1
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst > "$R/pot-expect.txt" 2>&1
mkdir -p "$R/pots" "$R/pcaps"; cp ../binTmp/*.pot "$R/pots/" 2>/dev/null; cp ../binTmp/*.pcap "$R/pcaps/" 2>/dev/null
echo "[$n] mtu probe..."
cd .. && misc/pot/mtu/run.sh p4lang-xsk > "$R/mtu.txt" 2>&1
echo done > "$R/DONE"
chown -R "$SUDO_UID:$SUDO_GID" "$R"
echo "[$n] finished:"; grep -ahE "summary:" "$R"/tester-*.log | cut -c40-; tail -1 "$R/pot-expect.txt"; head -1 "$R/mtu.txt"; grep -E "platform|x0a:" "$R/startup.txt"
