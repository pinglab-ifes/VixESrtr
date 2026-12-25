#!/usr/bin/env python3
"""Ownership of a dataplane key on a C engine (ADR-0009 regression test 5).

A scripted controller plays the Java side of the p4lang connection for p4udp (the p4emu
engine over UDP ports) and sends messages Java itself never sends, with a covering route present:

  port 1  ingress: the frames to the protected prefix are sent here
  port 2  egress: towards the pot neighbour (neighbour 4100)
  port 0  the cpu port: a punted frame arrives here

The protected prefixes 10.9.9.0/24 and fd09:9::/32 are covered by 10.9.0.0/16 and fd09::/16 to
the same neighbour as plain ip. Each case installs an entry on the key, sends a delete of another
kind for the same key, and sends a frame to it:
  potroute + myaddr_del      the delete Java sent after a reconnection before ADR-0009 (B3)
  potroute + droproute4_del
  potroute + route4_del
  punt (myaddr4) + potroute4_del, valid and malformed
Since ADR-0009 phase 3 the engine refuses each of them: the entry stays (the frame still leaves
as pot, or still goes to the cpu port), the engine logs "ownership-refused" with its counter, and
a refused potroute_del is answered "fail ownership-refused" (a malformed one keeps its validation
answer). The delete of the matching kind then removes the entry, and the covering route applies
again. Phase 1 recorded the gap with an
earlier version of this script (docs/research/pot/evidence/adr-0009-phase1/).

usage: ownership.py <p4udp.bin> <log file>
Prints every case and its frames; exits 1 if a case does not behave as required.
"""
import os
import select
import socket
import subprocess
import sys
import time

VRF = 1
NH = 4100
SRC_MAC = bytes.fromhex("000000000101")
DP_MAC = bytes.fromhex("000000000102")
RID = "000000000000000000004003fff0401c"
PFX = "10.9.9.0/24"
COVER = "10.9.0.0/16"
PFX6 = "fd09:9::/32"
COVER6 = "fd09::/16"
fails = []


def check(name, ok, detail=""):
    print("%-72s %s %s" % (name, "PASS" if ok else "FAIL", detail), flush=True)
    if not ok:
        fails.append(name)


def ipv4_frame(dst="10.9.9.9", payload=b"adr9-own"):
    """an ipv4 udp frame from 10.0.1.2 to dst, with a valid header checksum"""
    udp = (1).to_bytes(2, "big") + (2).to_bytes(2, "big") + (8 + len(payload)).to_bytes(2, "big") + b"\0\0" + payload
    hdr = bytearray(b"\x45\x00" + (20 + len(udp)).to_bytes(2, "big") + b"\0\0\0\0" + b"\x40\x11\0\0"
                    + socket.inet_aton("10.0.1.2") + socket.inet_aton(dst))
    s = sum(int.from_bytes(hdr[i:i + 2], "big") for i in range(0, 20, 2))
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    hdr[10:12] = (~s & 0xFFFF).to_bytes(2, "big")
    return DP_MAC + SRC_MAC + b"\x08\x00" + bytes(hdr) + udp


def ipv6_frame(dst="fd09:9::9", payload=b"adr9-own"):
    """an ipv6 udp frame from fd00::2 to dst (the engine does not check the udp checksum)"""
    udp = (1).to_bytes(2, "big") + (2).to_bytes(2, "big") + (8 + len(payload)).to_bytes(2, "big") + b"\0\0" + payload
    hdr = (b"\x60\0\0\0" + len(udp).to_bytes(2, "big") + b"\x11\x40"
           + socket.inet_pton(socket.AF_INET6, "fd00::2") + socket.inet_pton(socket.AF_INET6, dst))
    return DP_MAC + SRC_MAC + b"\x86\xdd" + hdr + udp


class Engine:
    def __init__(self, binary, log):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        cport = self.srv.getsockname()[1]
        self.ports = []
        args = []
        for i in range(3):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            self.ports.append(s)
        dpl = []
        for i in range(3):
            t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            t.bind(("127.0.0.1", 0))
            dpl.append(t.getsockname()[1])
            t.close()
        for i in range(3):
            self.ports[i].connect(("127.0.0.1", dpl[i]))
            args += [str(dpl[i]), str(self.ports[i].getsockname()[1])]
        env = dict(os.environ, p4emuNOCONS="1")
        self.proc = subprocess.Popen([binary, "127.0.0.1", str(cport), "0", "127.0.0.1", "127.0.0.1"] + args,
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env)
        self.srv.settimeout(20)
        self.conn, _ = self.srv.accept()
        self.rf = self.conn.makefile("r")
        self.hello = []
        while True:
            ln = self.rf.readline()
            if not ln:
                raise SystemExit("engine closed before nomore")
            ln = ln.strip()
            self.hello.append(ln)
            if ln == "nomore":
                break
        self.conn.setblocking(False)
        self.buf = ""
        self.states = []
        self.op = 0

    def send(self, *lines):
        for ln in lines:
            self.conn.sendall((ln + " \n").encode())
        time.sleep(0.3)
        self.drain()

    def drain(self):
        while True:
            try:
                d = self.conn.recv(65536)
            except BlockingIOError:
                break
            if not d:
                break
            self.buf += d.decode(errors="replace")
        *lines, self.buf = self.buf.split("\n")
        for ln in lines:
            if ln.startswith("potstate "):
                self.states.append(ln.split())

    def pot(self, line):
        """a pot message: returns its potstate verdict (ok or fail <reason>)"""
        self.op += 1
        op = str(self.op)
        self.send(line.format(op=op))
        end = time.time() + 5
        while time.time() < end:
            for st in self.states:
                if st[2] == op:
                    return " ".join(st[7:])
            time.sleep(0.1)
            self.drain()
        return "no answer"

    def exchange(self, frame, wait=0.8):
        """send a frame on port 1; return the frames seen on port 2 and on the cpu port"""
        for p in self.ports:
            while select.select([p], [], [], 0)[0]:
                p.recv(65536)
        self.ports[1].send(frame)
        out = {0: [], 2: []}
        end = time.time() + wait
        while time.time() < end:
            r, _, _ = select.select([self.ports[0], self.ports[2]], [], [], 0.05)
            for p in r:
                out[self.ports.index(p)].append(p.recv(65536))
        return out[2], out[0]

    def close(self):
        try:
            self.conn.close()
        finally:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def kind(out, cpu):
    """what became of the frame"""
    if len(out) == 1 and out[0][12:14] == b"\x88\xb5":
        return "pot"
    if len(out) == 1 and out[0][12:14] in (b"\x08\x00", b"\x86\xdd"):
        return "plain"
    if not out and cpu:
        return "punt"
    if not out and not cpu:
        return "drop"
    return "other(%d out, %d cpu)" % (len(out), len(cpu))


def refused(path):
    """the last ownership-refused counter the engine logged, 0 if none"""
    n = 0
    with open(path, errors="replace") as f:
        for ln in f:
            if "ownership-refused" in ln:
                n = int(ln.split()[-1])
    return n


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    path = argv[1]
    log = open(path, "w")
    e = Engine(argv[0], log)
    caps = next((h for h in e.hello if h.startswith("capabilities ")), "")
    check("engine announces pot-v1 and crc4ever-crc32c", " pot-v1" in caps and "pot-crc4ever-crc32c" in caps)
    e.send("portvrf_add 1 %d" % VRF, "portvrf_add 2 %d" % VRF,
           "neigh4_add %d 10.0.2.2 00:00:00:00:02:02 %d 00:00:00:00:02:01 2" % (NH, VRF), "nhop2port_add %d 2 2" % NH,
           "route4_add %s %d 10.0.2.2 %d %d" % (COVER, NH, VRF, VRF),
           "neigh6_add %d fd00:2::2 00:00:00:00:02:02 %d 00:00:00:00:02:01 2" % (NH + 1, VRF), "nhop2port_add %d 2 2" % (NH + 1),
           "route6_add %s %d fd00:2::2 %d %d" % (COVER6, NH + 1, VRF, VRF))
    check("potport accepted", e.pot("potport_add {op} 2 01") == "ok")
    pot4 = "potroute4_%s {op} %s %d 10.0.2.2 %d %s 101 01 0 static 00000000" % ("%s", PFX, NH, VRF, RID)
    pot6 = "potroute6_%s {op} %s %d fd00:2::2 %d %s 102 01 0 static 00000000" % ("%s", PFX6, NH + 1, VRF, RID)
    f4, f6 = ipv4_frame(), ipv6_frame()
    check("control: without an entry on the key, the covering route forwards plain ipv4", kind(*e.exchange(f4)) == "plain")
    check("control: without an entry on the key, the covering route forwards plain ipv6", kind(*e.exchange(f6)) == "plain")

    cases = [
        ("myaddr4_del (Java after a reconnection, before ADR-0009)", pot4, f4, "myaddr4_del %s -1 %d" % (PFX, VRF)),
        ("droproute4_del", pot4, f4, "droproute4_del %s %d" % (PFX, VRF)),
        ("route4_del", pot4, f4, "route4_del %s %d 10.0.2.2 %d %d" % (PFX, NH, VRF, VRF)),
        ("myaddr6_del", pot6, f6, "myaddr6_del %s -1 %d" % (PFX6, VRF)),
    ]
    for name, potroute, frame, delete in cases:
        st = e.pot(potroute % "add")
        got = kind(*e.exchange(frame))
        check("%s: potroute installed, frame leaves as pot" % name, st == "ok" and got == "pot", "%s, %s" % (st, got))
        before = refused(path)
        e.send(delete)
        got = kind(*e.exchange(frame))
        check("%s on the potroute key: refused, frame still leaves as pot" % name, got == "pot", got)
        check("%s: ownership-refused grew by one" % name, refused(path) == before + 1, "%d -> %d" % (before, refused(path)))
        st = e.pot(potroute % "del")
        got = kind(*e.exchange(frame))
        check("%s: potroute_del removes the potroute, the covering route applies" % name, st == "ok" and got == "plain",
              "%s, %s" % (st, got))

    e.send("myaddr4_add %s -1 %d" % (PFX, VRF))
    got = kind(*e.exchange(f4))
    check("punt (myaddr4) installed: frame goes to the cpu port", got == "punt", got)
    before = refused(path)
    st = e.pot(pot4 % "del")
    got = kind(*e.exchange(f4))
    check("potroute4_del on the punted key: answered fail ownership-refused, frame still punted",
          st == "fail ownership-refused" and got == "punt", "%s, %s" % (st, got))
    check("potroute4_del on the punted key: ownership-refused grew by one", refused(path) == before + 1,
          "%d -> %d" % (before, refused(path)))
    # a potroute_del that fails validation goes through the fail-closed path, which removes
    # the key's punt only when it is the engine's own
    before = refused(path)
    bad = "potroute4_del {op} %s %d 10.0.2.2 %d %s 101 01 0 static 000000" % (PFX, NH, VRF, RID)
    st = e.pot(bad)
    got = kind(*e.exchange(f4))
    check("malformed potroute4_del on the punted key: answered fail bad-payload, frame still punted",
          st == "fail bad-payload" and got == "punt", "%s, %s" % (st, got))
    check("malformed potroute4_del on the punted key: ownership-refused grew by one", refused(path) == before + 1,
          "%d -> %d" % (before, refused(path)))
    e.send("myaddr4_del %s -1 %d" % (PFX, VRF))
    got = kind(*e.exchange(f4))
    check("myaddr4_del removes the punt, the covering route applies", got == "plain", got)
    e.close()
    print("RESULT: %d failed" % len(fails))
    for f in fails:
        print("FAILED: " + f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
