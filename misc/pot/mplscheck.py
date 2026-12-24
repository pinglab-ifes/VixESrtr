#!/usr/bin/env python3
"""Check the mpls label stacks a self-test captured.

usage: mplscheck.py [--base DIR] TEST.tst ...
       mplscheck.py PCAP SPEC ...

A test declares its checks as comment lines, one per expectation:

    ! mplscheck <capture, relative to DIR (default src)> <condition>...

conditions, all must hold for a frame to count:
  labels=16003,16004   the exact label stack, top first ('-' for none)
  type=88b5            the outer ethertype (8847 for mpls)
  src=A dst=B          the addresses of the ip packet under the labels; for a polka (8842) or
                       proof of transit (88b5) frame, of the packet it carries, matched only when
                       the check names that type, so that checks without a type keep their meaning
  icmp=echo:4369       an icmp echo request (or reply:<id>) with that identifier
  min=N max=N          how many frames must match (default min=1)

Prints every label stack seen, with its inner addresses, then each check; exits 1 if a
check fails or a capture is missing. Written for ADR-0008: it shows which labelled packets
crossed a pot headend without entering proof of transit.
"""
import collections
import ipaddress
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pothop  # noqa: E402


POLKA = (0x8842, 0x88b5)


def parse(fr):
    """(outer ethertype, label stack, (src, dst) or None, icmp (kind, id) or None)"""
    typ = struct.unpack(">H", fr[12:14])[0]
    outer = typ
    p = fr[14:]
    labs = []
    while typ in (0x8847, 0x8848) and len(p) >= 4:
        w = int.from_bytes(p[:4], "big")
        labs.append(w >> 12)
        p = p[4:]
        if w & 0x100:
            typ = {4: 0x0800, 6: 0x86dd}.get(p[0] >> 4, 0) if p else 0
            break
    if typ in POLKA and len(p) >= 20:
        # polka: version, ttl, inner ethertype, routeid (16); proof of transit adds validator,
        # algorithm, body length, epoch, profile (4) and the body, as misc/pot/pothop.py reads it
        inner = struct.unpack(">H", p[2:4])[0]
        skip = 20 if typ == 0x8842 else (28 + p[22] if len(p) >= 28 else len(p))
        typ, p = inner, p[skip:]
    pr = pothop.ip_pair(typ, p)
    pr = pr[:2] if pr else None
    icmp = None
    if typ == 0x0800 and len(p) >= 28 and p[9] == 1:
        h = (p[0] & 15) * 4
        if len(p) >= h + 8 and p[h] in (0, 8):
            icmp = ("echo" if p[h] == 8 else "reply", struct.unpack(">H", p[h + 4:h + 6])[0])
    elif typ == 0x86dd and len(p) >= 48 and p[6] == 58 and p[40] in (128, 129):
        icmp = ("echo" if p[40] == 128 else "reply", struct.unpack(">H", p[44:46])[0])
    return outer, tuple(labs), pr, icmp


def matches(f, cond):
    outer, labs, pr, icmp = f
    if outer in POLKA and "type" not in cond:
        pr = None
    for k, v in cond.items():
        if k == "labels":
            want = () if v == "-" else tuple(int(x) for x in v.split(","))
            if labs != want:
                return False
        elif k == "type":
            if outer != int(v, 16):
                return False
        elif k in ("src", "dst"):
            if pr is None or pr[0 if k == "src" else 1] != str(ipaddress.ip_address(v)):
                return False
        elif k == "icmp":
            kind, ident = v.split(":")
            if icmp != (kind, int(ident, 0)):
                return False
        else:
            raise SystemExit("unknown condition %s" % k)
    return True


def check(pcap, specs):
    """specs: list of condition strings; returns the number of failed checks"""
    if not os.path.exists(pcap):
        print("FAIL %s: capture missing" % pcap)
        return max(1, len(specs))
    frames = [parse(fr) for (t, fr) in pothop.read_pcap(pcap) if len(fr) >= 14]
    seen = collections.Counter((f[0], f[1], f[2]) for f in frames if f[1] or f[0] in (0x8842, 0x88b5))
    print("== %s: %d frames" % (pcap, len(frames)))
    for (outer, labs, pr), n in sorted(seen.items(), key=str):
        print("  %5d  type %04x labels %-14s %s" % (n, outer, ",".join(map(str, labs)) or "-", "%s > %s" % pr if pr else ""))
    bad = 0
    for spec in specs:
        cond = dict(x.split("=", 1) for x in spec.split())
        lo = int(cond.pop("min", "1"))
        hi = int(cond.pop("max", "-1"))
        n = sum(1 for f in frames if matches(f, cond))
        ok = n >= lo and (hi < 0 or n <= hi)
        bad += not ok
        print("  %s %s: %d frames" % ("ok  " if ok else "FAIL", spec, n))
    return bad


def main(argv):
    base = "src"
    if argv[:1] == ["--base"]:
        base, argv = argv[1], argv[2:]
    if not argv:
        print(__doc__)
        return 2
    bad = 0
    if argv[0].endswith(".tst"):
        for tst in argv:
            todo = collections.OrderedDict()
            with open(tst) as f:
                for ln in f:
                    if ln.startswith("! mplscheck "):
                        w = ln.split(None, 3)
                        todo.setdefault(os.path.normpath(os.path.join(base, w[2])), []).append(w[3].strip() if len(w) > 3 else "")
            for pcap, specs in todo.items():
                bad += check(pcap, specs)
    else:
        bad = check(argv[0], argv[1:])
    print("mpls checks: %s" % ("ok" if not bad else "%d failed" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
