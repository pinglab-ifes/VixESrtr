#!/usr/bin/env python3
"""Check the hop by hop captures of a TC-HET test against the independent reference.

usage: pothop.py [--csv OUT.csv] TESTDIR [TESTDIR...]

TESTDIR is named after the test (p4lang-polkahet02) and holds its captures:
  <shell>-port<N>-tx.pcap, -rx.pcap a dataplane port (misc/pot/p4veth.sh, P4VETH_PCAP):
                                     tx what the dataplane sent, rx what it was given; port 1
                                     faces the node before it in the chain, port 2 the next,
                                     port 0 is the cpu port to its controller
  <test>-r1-eth1.pcap, -r10-eth1.pcap the java ends (tester pcap command)

The plan of the test (paths, profile ids, measured traffic, injected frames) comes from
misc/pot/genhet.py; every routeid, next hop and proof is recomputed with misc/pot/potref.py,
which shares no code with the java or c implementations. For every polka (0x8842) and proof
of transit (0x88b5) frame, the sender and the receiver come from the capture (file name and
direction; on the java captures the source mac), and:
  - the routeid must be the one of a planned path and the link a hop of that path, and the
    routeid must decode, at the sender, to the receiver (routeID mod P)
  - the proof must be the accumulated crc4ever of the nodes before the receiver
  - the same packet (same inner bytes) seen on consecutive hops must lose one ttl per hop
  - injected frames are recognised byte for byte and reported with the verdict expected
every hop of every planned path must be seen at least once. From the marker frame (0x88b6)
on, the measured traffic must not cross the protected region as plain ip (labelled or not:
segment routing would carry it past the headend's pot route), no polka or pot
frame may be punted to a controller, and a controller may send polka or pot frames out of
its dataplane only when they are the injected ones (no software fallback).
A second marker, whose payload says "measured end", ends the measured phase; what follows is
the after phase of a test (for example the pot profile removed: ADR-0008), where only the
measured traffic planned with "phase": "after" is checked. A measured flow planned with
"expect": "bypass" must cross the region unprotected (with "labels", with exactly that label
stack on every such frame); any other must not cross it as plain ip or mpls.
Prints a per hop table (routeid, ttl, proof, expected proof, frames) and exits 1 on a
mismatch.
"""
import ipaddress
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import genhet  # noqa: E402
import potref  # noqa: E402

SHELL_NODE = {be: k for (k, r, d, be) in genhet.NODES if be}
# the BMv2 tests (polkahet20 to 25) have the bmv2v dataplane at the node of xsk
SHELL_NODE[genhet.BMV2_NODE[3]] = genhet.BMV2_NODE[0]


def read_pcap(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            end = "<"
        elif magic in (0xd4c3b2a1, 0x4d3cb2a1):
            end = ">"
        else:
            raise SystemExit("%s: not a pcap file" % path)
        nano = magic in (0xa1b23c4d, 0x4d3cb2a1)
        link = struct.unpack(end + "I", hdr[20:24])[0]
        if link != 1:
            raise SystemExit("%s: link type %d, not ethernet" % (path, link))
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, orig = struct.unpack(end + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / (1e9 if nano else 1e6), data


def link_of(fname, shells=None):
    """(sender, receiver) for every frame of a dataplane capture, or the java end node;
    shells: the node of each shell in this test (genhet meta), else the default chain"""
    m = re.match(r"(pcap|dpdk|xsk|xdp|bmv2v|tof2v)-port(\d+)-(tx|rx)\.pcap$", fname)
    if m:
        k = (shells or SHELL_NODE)[m.group(1)]
        port = int(m.group(2))
        if port == 0:
            return ("cpu", k, m.group(3))
        nb = {1: k - 1, 2: k + 1}.get(port)
        if nb is None:
            return None
        return ("dp", (k, nb) if m.group(3) == "tx" else (nb, k))
    m = re.match(r".*-r(1|10)-eth1\.pcap$", fname)
    if m:
        return ("java", 1 if m.group(1) == "1" else 6)
    return None


def acc(path, upto):
    """the proof after the nodes path[0..upto-1] processed the packet (crc4ever-crc32c)"""
    a = potref.seed(genhet.ALG, 0, b"")
    for j in range(upto):
        a = potref.hop(a, potref.POLYS[path[j]], path[j + 1])
    return a


def ip_pair(typ, p):
    """source and destination of an ip packet, under any mpls labels (segment routing), and
    the label stack"""
    labels = []
    while typ in (0x8847, 0x8848) and len(p) >= 4:
        labels.append(struct.unpack(">I", p[:4])[0] >> 12)
        bos = p[2] & 1
        p = p[4:]
        if bos:
            typ = {4: 0x0800, 6: 0x86dd}.get(p[0] >> 4, 0) if p else 0
    try:
        if typ == 0x0800 and len(p) >= 20:
            return str(ipaddress.ip_address(p[12:16])), str(ipaddress.ip_address(p[16:20])), tuple(labels)
        if typ == 0x86dd and len(p) >= 40:
            return str(ipaddress.ip_address(p[8:24])), str(ipaddress.ip_address(p[24:40])), tuple(labels)
    except ValueError:
        pass
    return None


def norm(a):
    return str(ipaddress.ip_address(a))


def check(tdir, meta, csv):
    name = meta["name"]
    bad = []
    flows = {}
    for fi, f in enumerate(meta["flows"]):
        rid = potref.route_id(f["path"])
        for pid in f["profiles"]:
            flows[(rid, pid)] = (fi, f)
    legacy = {}
    for li, f in enumerate(meta["legacy"]):
        legacy[potref.route_id(f["path"])] = (li, f)
    injected = {bytes.fromhex(i["frame"]): i for i in meta["inject"]}
    measured = [(norm(m["src"]), norm(m["dst"]), set(m["region"]), m.get("expect", "protected"), m.get("phase", "measured"),
                 tuple(m["labels"]) if m.get("labels") else None) for m in meta["measured"]]
    hops = {}       # (kind, flow, pid, sender, receiver, ttl, rid, body, expected) -> [count, captures]
    seen = {}       # (kind, flow, pid, sender, receiver) -> time of the last frame
    trace = {}      # (rid, pid, inner) -> {hop index: set(ttl)}
    plain = []
    cpu = []
    markers = []
    ends = []
    injseen = {}
    files = sorted(os.listdir(tdir))
    for fn in files:
        lk = link_of(fn, meta.get("shells"))
        if lk is None:
            continue
        for (t, fr) in read_pcap(os.path.join(tdir, fn)):
            if lk[0] == "cpu":
                # the cpu port: the port number, then the frame; tx punted to the controller,
                # rx sent by the controller out of that port
                if len(fr) >= 18 and struct.unpack(">H", fr[16:18])[0] in (0x8842, 0x88b5):
                    cpu.append((t, fn, lk[1], lk[2], fr[16:]))
                continue
            if len(fr) < 14:
                continue
            typ = struct.unpack(">H", fr[12:14])[0]
            if lk[0] == "dp":
                snd, rcv = lk[1]
            else:
                k = lk[1]
                nb = 2 if k == 1 else 5
                snd, rcv = (k, nb) if fr[6:12] == genhet.macb(genhet.jmac(k)) else (nb, k)
            if typ == genhet.MARKER:
                (ends if b"measured end" in fr else markers).append(t)
                continue
            p = fr[14:]
            if typ in (0x0800, 0x86dd, 0x8847, 0x8848):
                pr = ip_pair(typ, p)
                if pr is not None:
                    plain.append((t, fn, snd, rcv, pr))
                continue
            if typ not in (0x8842, 0x88b5):
                continue
            raw = fr[12:]
            if len(p) < 20:
                bad.append("%s: truncated polka frame" % fn)
                continue
            ttl, rid = p[1], p[4:20]
            if raw in injected:
                inj = injected[raw]
                injseen.setdefault(inj["kind"] + ":" + str(inj["profile"]), []).append(fn)
                if (snd, rcv) != (inj["sender"], inj["receiver"]):
                    bad.append("%s: injected %s seen on %d>%d, planned %d>%d" % (fn, inj["kind"], snd, rcv, inj["sender"], inj["receiver"]))
                key = ("inject " + inj["kind"], -1, inj["profile"], snd, rcv, ttl, rid.hex(),
                       raw[30:34].hex() if typ == 0x88b5 else "-", "egress: " + inj["expect"])
                ent = hops.setdefault(key, [0, set()])
                ent[0] += 1
                ent[1].add(fn)
                continue
            if typ == 0x88b5:
                if len(p) < 32:
                    bad.append("%s: truncated pot frame" % fn)
                    continue
                vf, alg, blen, epoch = p[20], p[21], p[22], p[23]
                pid = struct.unpack(">I", p[24:28])[0]
                body = p[28:32]
                inner = p[32:]
                ent = flows.get((rid, pid))
                if ent is None:
                    bad.append("%s: pot frame %d>%d routeid %s profile %d is not planned" % (fn, snd, rcv, rid.hex(), pid))
                    continue
                fi, f = ent
                kind = "pot"
            else:
                pid = 0
                body = None
                inner = p[20:]
                ent = legacy.get(rid)
                if ent is None:
                    bad.append("%s: polka frame %d>%d routeid %s is not planned" % (fn, snd, rcv, rid.hex()))
                    continue
                fi, f = ent
                kind = "polka"
            chain = [f["head"]] + f["path"]
            if snd not in chain[:-1] or chain[chain.index(snd) + 1] != rcv:
                bad.append("%s: %s frame on %d>%d, not a hop of %s" % (fn, kind, snd, rcv, ">".join(map(str, chain))))
                continue
            i = chain.index(snd)
            if i > 0 and potref.decode(rid, snd) != rcv:
                bad.append("%s: routeid %s decodes at node %d to %d, sent to %d" % (fn, rid.hex(), snd, potref.decode(rid, snd), rcv))
            exp = "-"
            got = "-"
            if kind == "pot":
                if (vf, alg, blen, epoch) != (0x10, genhet.ALG, 4, 0):
                    bad.append("%s: pot header %02x %02x %d %d" % (fn, vf, alg, blen, epoch))
                exp = "%08x" % acc(f["path"], i)
                got = body.hex()
                if got != exp:
                    bad.append("%s: proof on %d>%d is %s, the reference gives %s (profile %d)" % (fn, snd, rcv, got, exp, pid))
            key = (kind, fi, pid, snd, rcv, ttl, rid.hex(), got, exp)
            e = hops.setdefault(key, [0, set()])
            e[0] += 1
            e[1].add(fn)
            sk = (kind, fi, pid, snd, rcv)
            seen[sk] = max(seen.get(sk, 0), t)
            trace.setdefault((kind, rid, pid, inner), {}).setdefault(i, set()).add(ttl)
    # the measured phase starts at the marker
    if not markers:
        bad.append("no marker frame: the start of the measured phase is unknown")
    t0 = min(markers) if markers else 0
    t1 = min(ends) if ends else float("inf")

    def phase(t):
        return None if t < t0 else ("measured" if t < t1 else "after")
    # every hop of every planned path, pot with each profile and the legacy path, seen in the
    # measured phase
    for fi, f in enumerate(meta["flows"]):
        chain = [f["head"]] + f["path"]
        for pid in f["profiles"]:
            for j in range(len(chain) - 1):
                if seen.get(("pot", fi, pid, chain[j], chain[j + 1]), -1) < t0:
                    bad.append("no capture of profile %d on hop %d>%d in the measured phase" % (pid, chain[j], chain[j + 1]))
    for li, f in enumerate(meta["legacy"]):
        chain = [f["head"]] + f["path"]
        for j in range(len(chain) - 1):
            if seen.get(("polka", li, 0, chain[j], chain[j + 1]), -1) < t0:
                bad.append("no capture of legacy polka on hop %d>%d in the measured phase" % (chain[j], chain[j + 1]))
    for i in meta["inject"]:
        if (i["kind"] + ":" + str(i["profile"])) not in injseen:
            bad.append("injected %s (profile %d) not captured" % (i["kind"], i["profile"]))
    # one ttl less per hop, packet by packet
    traced = 0
    for (kind, rid, pid, inner), by in trace.items():
        idx = sorted(by)
        if len(idx) < 2:
            continue
        traced += 1
        for a, b in zip(idx, idx[1:]):
            want = {t - (b - a) for t in by[a]}
            if not (by[b] & want):
                bad.append("%s profile %d: ttl %s at hop %d but %s at hop %d" % (kind, pid, sorted(by[a]), a, sorted(by[b]), b))
    # the measured traffic never crosses the protected region as plain ip
    # a flow planned with expect bypass (ADR-0008 phase 1) must cross unprotected: it reproduces
    # the gap; any other must not
    unprot = 0
    bypass = {}
    for (t, fn, snd, rcv, (sa, da, labs)) in plain:
        ph = phase(t)
        if ph is None:
            continue
        for (ms, md, region, want, mph, mlabs) in measured:
            if mph != ph:
                continue
            if (sa, da) == (ms, md) and snd in region and rcv in region:
                if want == "bypass":
                    if mlabs is not None and labs != mlabs:
                        bad.append("%s: %s > %s crossed %d>%d with labels %s, planned %s" % (fn, sa, da, snd, rcv, list(labs), list(mlabs)))
                        continue
                    bypass[(ms, md, ph)] = bypass.get((ms, md, ph), 0) + 1
                    continue
                unprot += 1
                bad.append("%s: measured traffic %s > %s crossed %d>%d as plain ip or mpls (%s phase)" % (fn, sa, da, snd, rcv, ph))
    for (ms, md, region, want, mph, mlabs) in measured:
        if want == "bypass" and not bypass.get((ms, md, mph)):
            bad.append("expected bypass not reproduced: %s > %s never crossed the region unprotected (%s phase)" % (ms, md, mph))
    punts = outs = 0
    for (t, fn, k, d, raw) in cpu:
        if phase(t) != "measured":
            continue
        if d == "tx":
            punts += 1
            bad.append("%s: a polka or pot frame was punted to %s in the measured phase" % (fn, genhet.rname(k)))
        elif raw in injected:
            outs += 1
        else:
            bad.append("%s: %s sent a polka or pot frame of its own in the measured phase" % (fn, genhet.rname(k)))
    # report
    nm = {k: "%s(%s)" % (genhet.rname(k), genhet.backend(k)) for k in range(1, 7)}
    # the shells of this test (BMv2 and Tofino variants put them at other nodes)
    for (be, k) in (meta.get("shells") or {}).items():
        nm[k] = "%s(%s)" % (genhet.rname(k), be)
    print("== %s" % name)
    for fi, f in enumerate(meta["flows"]):
        print("pot path %s, profiles %s, routeid %s" % (" > ".join(nm[k] for k in [f["head"]] + f["path"]),
                                                       " ".join(map(str, f["profiles"])), potref.route_id(f["path"]).hex()))
    for li, f in enumerate(meta["legacy"]):
        print("legacy path %s, routeid %s" % (" > ".join(nm[k] for k in [f["head"]] + f["path"]), potref.route_id(f["path"]).hex()))
    def order(k):
        kind, fi, pid, snd = k[0], k[1], k[2], k[3]
        src = meta["legacy"] if kind == "polka" else meta["flows"]
        chain = [src[fi]["head"]] + src[fi]["path"] if fi >= 0 else []
        return (kind != "pot", kind, fi, pid, chain.index(snd) if snd in chain else snd, -k[5])

    print("  %-16s %-7s %-9s %-4s %-8s %-22s %-6s %s" % ("kind", "profile", "hop", "ttl", "proof", "expected", "frames", "captures"))
    for key in sorted(hops, key=order):
        kind, fi, pid, snd, rcv, ttl, rid, got, exp = key
        n, caps = hops[key]
        hop = "%s>%s" % (genhet.rname(snd), genhet.rname(rcv))
        print("  %-16s %-7s %-9s %-4d %-8s %-22s %-6d %s" % (kind, pid or "-", hop, ttl, got, exp, n, ",".join(sorted(caps))))
        if csv is not None:
            csv.write("%s,%s,%s,%s,%s,%s,%d,%s,%s,%s,%d,%s\n" % (name, kind, pid, genhet.rname(snd), genhet.rname(rcv), rid, ttl, got, exp,
                                                              "ok" if (got == exp or kind != "pot") else "MISMATCH", n, " ".join(sorted(caps))))
    print("packets traced over two hops or more: %d; plain ip frames (mpls included) after the marker: %d checked, %d unprotected" %
          (traced, sum(1 for p in plain if p[0] >= t0), unprot))
    for (k, n) in sorted(bypass.items()):
        print("expected bypass reproduced: %s > %s crossed the protected region unprotected in %d frames (%s phase)" % (k[0], k[1], n, k[2]))
    if ends:
        print("measured phase ended by the end marker; after it: %d plain ip frames" % sum(1 for p in plain if p[0] >= t1))
    sent = sum(1 for c in cpu if phase(c[0]) == "measured" and c[3] == "rx")
    print("cpu ports in the measured phase: %d polka or pot frames punted, %d sent by a controller, all injected: %s" %
          (punts, sent, "yes" if outs == sent else "no"))
    for b in bad:
        print("  BAD %s" % b)
    print("%s %s: %d hop records, %d problems" % ("FAIL" if bad else "ok  ", name, len(hops), len(bad)))
    return not bad


def main(argv):
    csv = None
    dirs = []
    i = 0
    while i < len(argv):
        if argv[i] == "--csv":
            csv = open(argv[i + 1], "w")
            csv.write("test,kind,profile,sender,receiver,routeid,ttl,proof,expected,verdict,frames,captures\n")
            i += 2
            continue
        dirs.append(argv[i])
        i += 1
    if not dirs:
        print(__doc__)
        return 2
    plans = genhet.plans()
    ok = True
    for d in dirs:
        name = os.path.basename(os.path.normpath(d))
        if name not in plans:
            print("FAIL %s: no such test in genhet.py" % name)
            ok = False
            continue
        ok = check(d, plans[name], csv) and ok
    if csv is not None:
        csv.close()
    print("hop by hop: %d tests, %s" % (len(dirs), "ok" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
