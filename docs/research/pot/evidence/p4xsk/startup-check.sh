#!/bin/bash
# start p4xsk once on two veths and record what it announces and how its xdp program is attached
for i in 0 1; do ip link add x${i}a type veth peer name x${i}b; ip link set x${i}a up; ip link set x${i}b up; done
python3 -c '
import socket,time
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",9557));s.listen(1)
c,_=s.accept();c.settimeout(3);d=b""
try:
    while b"nomore" not in d: d+=c.recv(4096)
except Exception: pass
for l in d.decode(errors="replace").splitlines():
    if l.startswith(("platform","capabilities","portname","cpuport")): print("controller got: "+l[:200]+(" ... pot tokens:" + " ".join(t for t in l.split() if t.startswith(("pot","crc4ever"))) if l.startswith("capabilities") else ""))
time.sleep(4)' &
sleep 1
stdbuf -oL /home/vixesrtr/VixESrtr/binTmp/p4xsk.bin 127.0.0.1 9557 1 drv x0a x1a > /tmp/xsksmoke.$$ 2>&1 &
sleep 4
ip -d link show x0a | grep -oE "xdp[a-z]*|prog/xdp id [0-9]+ name [a-z_]+|prog/xdp id [0-9]+" | sort -u | sed "s/^/x0a: /"
ip -d link show x1a | grep -oE "xdp[a-z]*|prog/xdp id [0-9]+" | sort -u | sed "s/^/x1a: /"
wait %1
kill %2 2>/dev/null; sleep 1
grep -vE "^ *$" /tmp/xsksmoke.$$ | head -12 | sed "s/^/p4xsk: /"; rm -f /tmp/xsksmoke.$$
