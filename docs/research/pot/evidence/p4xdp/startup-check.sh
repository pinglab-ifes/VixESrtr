#!/bin/bash
# start p4xdp once on two veths and record what it announces and how its ebpf program is attached
for i in 0 1; do ip link add x${i}a type veth peer name x${i}b; ip link set x${i}a up; ip link set x${i}b up; ip link set dev x${i}b xdpdrv obj /home/vixesrtr/VixESrtr/binTmp/p4xdp_pass.bin sec p4xdp_pass; done
python3 -c '
import socket,time
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",9558));s.listen(1)
c,_=s.accept();c.settimeout(3);d=b""
try:
    while b"nomore" not in d: d+=c.recv(4096)
except Exception: pass
for l in d.decode(errors="replace").splitlines():
    if l.startswith(("platform","capabilities","portname","cpuport")): print("controller got: "+l[:200]+(" ... pot tokens:" + " ".join(t for t in l.split() if t.startswith(("pot","crc4ever"))) if l.startswith("capabilities") else ""))
time.sleep(4)' &
sleep 1
stdbuf -oL /home/vixesrtr/VixESrtr/binTmp/p4xdp_user.bin 127.0.0.1 9558 1 drv x0a x1a > /tmp/xdpsmoke.$$ 2>&1 &
sleep 4
for l in x0a x1a; do ip -d link show $l | grep -oE "xdp[a-z]*|prog/xdp id [0-9]+ name [a-z_]+|prog/xdp id [0-9]+" | sort -u | sed "s/^/$l: /"; done
wait %1
kill %2 2>/dev/null; sleep 1
grep -vE "^ *$|^> " /tmp/xdpsmoke.$$ | head -14 | sed "s/^/p4xdp: /"; rm -f /tmp/xdpsmoke.$$
