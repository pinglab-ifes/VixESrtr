#!/usr/bin/env python3
"""Compare what two runs of the same test sent to the dataplane (misc/pot/p4rec.py recordings).

usage: p4cmp.py A.txt B.txt

Two parts:

1. The label table, strict. ADR-0008 phase 2 changes nothing but the label messages
   (label, unlabel, vpnlabel, mylabel, cpulabel, mysrv, of either family). Their add, mod
   and del are replayed per label into the final table that the dataplane holds at the end
   of the run. In each entry the label itself and every number of 128 or more (neighbour
   ids, outgoing labels: the router allocates them at random, so they differ between any
   two runs of the same jar) are replaced by '#'. The two final tables must be equal as
   multisets, byte for byte otherwise. The exit status is 0 when they are, 1 when not.

2. The whole stream, for information. Two runs of the same jar differ already: random
   labels, neighbour ids and port macs, and the number of mod messages a convergence
   produces depends on timing. Every line is normalised (decimal numbers of 1024 or more,
   random macs, link-local addresses derived from them, replaced by '#') and the lines whose
   count differs are counted and printed. Compare with two runs of the base jar.
"""
import collections
import re
import sys

NUM = re.compile(r"(?<![0-9a-fA-F:.])([0-9]+)(?![0-9a-fA-F:.])")
MAC = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b")
LL = re.compile(r"\bfe80::[0-9a-f:]+")
LABEL_MSG = re.compile(r"^(label|unlabel|vpnlabel|mylabel|mysrv)[46]$|^cpulabel$")


def norm(ln, big=1024):
    ln = LL.sub(lambda m: m.group(0) if m.group(0).startswith("fe80::200:ff:fe00:") else "#", ln)
    ln = MAC.sub(lambda m: m.group(1) if m.group(1).startswith("00:00:00:00:") else "#", ln)
    return NUM.sub(lambda m: "#" if int(m.group(1)) >= big else m.group(1), ln)


def lines(path):
    with open(path, errors="replace") as f:
        return [ln.rstrip("\n").strip() for ln in f if ln.strip() and not ln.startswith("# connection")]


def label_table(path):
    """final label table: (message family, label) -> normalised arguments"""
    tab = {}
    for ln in lines(path):
        w = ln.split()
        if "_" not in w[0]:
            continue
        name, act = w[0].rsplit("_", 1)
        if not LABEL_MSG.match(name) or act not in ("add", "mod", "del") or len(w) < 2:
            continue
        fam = name[-1] if name[-1] in "46" else "-"
        key = (fam, w[1])
        if act == "del":
            tab.pop(key, None)
            continue
        tab[key] = name + " # " + norm(" ".join(w[2:]), 128)
    return collections.Counter(tab.values())


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    a, b = label_table(argv[0]), label_table(argv[1])
    diff = [(ln, a[ln], b[ln]) for ln in sorted(set(a) | set(b)) if a[ln] != b[ln]]
    print("label table: %d entries and %d entries, differing: %d" % (sum(a.values()), sum(b.values()), len(diff)))
    for (ln, x, y) in diff[:40]:
        print("  %d %d  %s" % (x, y, ln))
    sa = collections.Counter(norm(ln) for ln in lines(argv[0]))
    sb = collections.Counter(norm(ln) for ln in lines(argv[1]))
    sd = [(ln, sa[ln], sb[ln]) for ln in sorted(set(sa) | set(sb)) if sa[ln] != sb[ln]]
    print("whole stream (information): %d lines and %d lines, lines whose count differs: %d" % (sum(sa.values()), sum(sb.values()), len(sd)))
    for (ln, x, y) in sd[:12]:
        print("  %d %d  %s" % (x, y, ln))
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
