#!/bin/bash
# one full p4xdp (ebpf) validation pass; run with sudo: sudo ~/pot-work/xdp/run.sh <n>
# everything that touches interfaces runs inside a fresh network namespace (misc/pot/netns-tester.sh)
[ "$(id -u)" = 0 ] && [ -n "$SUDO_UID" ] || { echo "run it with sudo"; exit 1; }
n=${1:?usage: sudo $0 <pass number>}
W=/home/vixesrtr/pot-work/xdp
R=$W/run$n; rm -rf "$R"; mkdir -p "$R"
cd /home/vixesrtr/VixESrtr
{ echo "commit $(git -c safe.directory='*' rev-parse HEAD)"; uname -r; echo "libbpf $(pkg-config --modversion libbpf) libxdp $(pkg-config --modversion libxdp)"; date -u; } > "$R/env.txt"
echo "[$n] verifier statistics and golden vectors through the ebpf program..."
"$W/ld" "$W/upstream.o" binTmp/p4xdp_kern.bin 2>&1 | grep -v "^libbpf" > "$R/verifier.txt"
./binTmp/p4xdpvec.bin misc/forward/pot_vectors_crc4ever.txt binTmp/p4xdp_kern.bin binTmp/p4xdp_krno.bin > "$R/p4xdpvec.txt" 2>&1
./binTmp/p4potvec.bin misc/forward/pot_vectors_crc4ever.txt > "$R/p4potvec.txt" 2>&1
echo "[$n] dataplane start check..."
misc/pot/netns-tester.sh "$W/smoke.sh" > "$R/startup.txt" 2>&1
cd src
rm -f ../binTmp/*.pot ../binTmp/*.pcap
echo "[$n] legacy PolKA rout180-181 (rout182-185 need mpolka, which p4xdp has not)..."
../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-rout18 other p4lang-xdp.ini discard 'p4lang-rout18[6-9]\.tst' retry 3 < <(sleep 86400) > "$R/tester-rout18.log" 2>&1
../.github/scripts/tester-result.sh "$R/tester-rout18.log" > "$R/result-rout18.txt" 2>&1
echo "[$n] proof of transit polkapot01-03..."
../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-xdp.ini retry 3 < <(sleep 86400) > "$R/tester-pot.log" 2>&1
../.github/scripts/tester-result.sh "$R/tester-pot.log" > "$R/result-pot.txt" 2>&1
python3 ../.github/scripts/pot-expect.py --base . ../cfg/p4lang-polkapot*.tst > "$R/pot-expect.txt" 2>&1
mkdir -p "$R/pots" "$R/pcaps"; cp ../binTmp/*.pot "$R/pots/" 2>/dev/null; cp ../binTmp/*.pcap "$R/pcaps/" 2>/dev/null
echo "[$n] mtu probe..."
cd .. && misc/pot/mtu/run.sh p4lang-xdp > "$R/mtu.txt" 2>&1
echo done > "$R/DONE"
chown -R "$SUDO_UID:$SUDO_GID" "$R"
echo "[$n] finished:"; cat "$R/verifier.txt"; tail -1 "$R/p4xdpvec.txt"; grep -ahE "summary:" "$R"/tester-*.log | cut -c40-; tail -1 "$R/pot-expect.txt"; head -1 "$R/mtu.txt"; grep -E "platform|x0a:" "$R/startup.txt"
