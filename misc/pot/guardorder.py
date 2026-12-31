#!/usr/bin/env python3
"""Check the order Java programs a restarted engine in (ADR-0009 section 4).

usage: guardorder.py ENGINE.log

The log is what misc/pot/respawn.sh writes with RESPAWN_LOG set: a line "respawn: start N"
for every start of the engine, then the engine's own output, where each command it gets is
printed as rx: 'table' 'op' 'arg'... (p4emu_msg.h).

A protected key is a (vrf, prefix) that gets a potroute in a start. For every start after
the first (a restart, with empty tables), every protected key must:
  - get a punt (myaddr add) as its first message, the guard;
  - get it before any route of the same vrf that covers it (route, labroute, polroute,
    mpolroute, vpnroute, srvroute, droproute with a shorter prefix that contains it).

Exits 1 if a check fails or if no restart was logged.
"""
import ipaddress
import re
import sys

RX = re.compile(r"rx: (.*)$")
ROUTES = ("route", "labroute", "polroute", "mpolroute", "vpnroute", "srvroute", "droproute", "myaddr", "potroute")


def parse(line):
    m = RX.search(line)
    if not m:
        return None
    return re.findall(r"'([^']*)'", m.group(1))


def key(w):
    """(table without afi, afi, op, vrf, network) of a route message, None for others"""
    if len(w) < 4:
        return None
    tab = w[0]
    if not tab[-1:] in "46" or tab[:-1] not in ROUTES:
        return None
    base, afi, op = tab[:-1], tab[-1], w[1]
    try:
        if base == "potroute":
            net = ipaddress.ip_network("%s/%s" % (w[3], w[4]), strict=False)
            vrf = w[7]
        else:
            net = ipaddress.ip_network("%s/%s" % (w[2], w[3]), strict=False)
            # the vrf follows the prefix: myaddr pfx len port vrf, droproute pfx len vrf,
            # route and the others pfx len hop nexthop vrf ...
            vrf = {"myaddr": w[5] if len(w) > 5 else None, "droproute": w[4] if len(w) > 4 else None}.get(base, w[6] if len(w) > 6 else None)
    except (ValueError, IndexError):
        return None
    return base, afi, op, vrf, net


def main(path):
    with open(path, errors="replace") as f:
        lines = f.read().splitlines()
    starts = []
    for ln in lines:
        if ln.startswith("respawn: start"):
            starts.append([])
            continue
        if not starts:
            continue
        w = parse(ln)
        if w is None:
            continue
        k = key(w)
        if k is not None:
            starts[-1].append(k)
    fails = 0
    checks = 0
    if len(starts) < 2:
        print("FAIL no restart logged (%d starts)" % len(starts))
        return 1
    for n, msgs in enumerate(starts[1:], 1):
        prot = []
        for base, afi, op, vrf, net in msgs:
            if base == "potroute" and op == "add" and (vrf, net) not in prot:
                prot.append((vrf, net))
        if not prot:
            print("FAIL start %d: no potroute, nothing to check" % n)
            fails += 1
            continue
        for vrf, net in prot:
            first = None
            cover = None
            for i, (base, afi, op, v, nt) in enumerate(msgs):
                if v != vrf or nt.version != net.version:
                    continue
                if nt == net and first is None:
                    first = (i, base, op)
                if base != "potroute" and nt.prefixlen < net.prefixlen and net.subnet_of(nt) and cover is None:
                    cover = (i, base, nt)
            checks += 1
            ok = first is not None and first[1] == "myaddr" and first[2] == "add"
            print("%s start %d vrf %s %s: first message %s" % ("ok  " if ok else "FAIL", n, vrf, net, "none" if first is None else "%s_%s (#%d)" % (first[1], first[2], first[0])))
            fails += not ok
            checks += 1
            ok = cover is None or (first is not None and first[0] < cover[0])
            print("%s start %d vrf %s %s: before any covering route%s" % ("ok  " if ok else "FAIL", n, vrf, net, "" if cover is None else " (%s %s, #%d)" % (cover[1], cover[2], cover[0])))
            fails += not ok
    print("guard order: %d checks, %d failed" % (checks, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
