#!/usr/bin/env python3
"""Check the proof of transit counters recorded by the mpls-polkapot self-tests.

Each cfg/mpls-polkapot*.tst ends with an output block that the freeRtr tester
writes to ../binTmp/<test>.pot (relative to src/).  The block holds the
expectations and the captured "show polka pot counters" tables:

    pot-test mpls-polkapot02
    pot-expect r4 skip pass=0 route-mismatch>0
    pot-router r4
    <table rows>

An expectation names a router, a row (the first cell: profile, interface,
install entry, egress profile or answers server) and conditions
column<op>value with op one of = > >= < <=; a value that is not a number is
compared as text, with = only; an empty value (targets=) asks for an empty
cell. The label table of show mpls forwarding is read too: its second label
column, the outgoing label, is the column label.  A row written !row must not exist, with no
conditions.  A router name may carry a suffix, r2@pre, for a second snapshot
of the same router taken at another moment of the test; d:column compares the
growth of a column since that snapshot (row of r2 minus row of r2@pre), for
counters a dataplane reports as totals since it started; d@name:column
compares with the snapshot r2@name instead, for the growth between two
moments of the test.

usage: pot-expect.py [--base DIR] TEST.tst ...
    For every test file, find the .pot it declares (path relative to DIR,
    default src), and check it.  A test that declares a .pot file that does
    not exist fails, so a test that stopped early is not silently skipped.

usage: pot-expect.py --pot FILE.pot ...
    Check .pot files directly.
"""
import os
import re
import sys

# [d[@snapshot]:]column<op>value. Names are words joined by single hyphens, never
# ending in one, so the column cannot swallow a hyphen of the operator ("x->3" is refused).
NAME = r"[a-z]+(?:-[a-z]+)*"
SNAP = r"[a-z0-9]+(?:-[a-z0-9]+)*"
COND = re.compile(r"^(d(?:@(" + SNAP + r"))?:)?(" + NAME + r")(>=|<=|=|>|<)(\S*)$")


def parse_tables(lines):
    """rows of one router: {row name: {column: value}}"""
    rows = {}
    cols = None
    for ln in lines:
        # fancy tables use |, raw tables (after terminal table raw, as dping sets) use ;
        sep = "|" if "|" in ln else (";" if ";" in ln else None)
        if sep is None:
            continue
        cells = [c.strip() for c in ln.strip().strip(sep).split(sep)]
        if not cells or not cells[0]:
            continue
        if set(cells[0]) <= set("~-_"):
            continue
        if cells[0] in ("profile", "interface", "entry", "egress", "answers", "dpport", "dpprof", "fallback", "steer",
                        "steering-disabled", "label", "category", "protect", "dpprotect"):
            cols = cells
            continue
        if cols is None or len(cells) != len(cols):
            continue
        rows[cells[0]] = dict(zip(cols, cells))
    return rows


def check_pot(path):
    """returns (test name, list of (ok, text))"""
    with open(path) as f:
        lines = f.read().splitlines()
    name = os.path.basename(path)
    expects = []
    routers = {}
    cur = None
    for ln in lines:
        if ln.startswith("pot-test "):
            name = ln.split()[1]
            continue
        if ln.startswith("pot-expect "):
            expects.append(ln.split()[1:])
            continue
        if ln.startswith("pot-router "):
            cur = ln.split()[1]
            routers.setdefault(cur, [])
            continue
        if cur is not None:
            routers[cur].append(ln)
    tables = {r: parse_tables(v) for r, v in routers.items()}
    res = []
    if not expects:
        res.append((False, "no expectations"))
    for e in expects:
        rtr, row, conds = e[0], e[1], e[2:]
        if rtr not in tables:
            res.append((False, "%s: no counters captured" % rtr))
            continue
        if row.startswith("!"):
            # the row must not exist, for example a prefix in the software fallback list
            res.append((row[1:] not in tables[rtr], "%s %s absent" % (rtr, row[1:])))
            continue
        if row not in tables[rtr]:
            res.append((False, "%s %s: no such row" % (rtr, row)))
            continue
        vals = tables[rtr][row]
        for c in conds:
            m = COND.match(c)
            if not m:
                res.append((False, "%s %s: bad condition %s" % (rtr, row, c)))
                continue
            delta, since, col, op, want = m.group(1), m.group(2) or "pre", m.group(3), m.group(4), m.group(5)
            if col not in vals:
                res.append((False, "%s %s: no column %s" % (rtr, row, col)))
                continue
            if delta:
                snap = rtr.split("@")[0] + "@" + since
                pre = tables.get(snap, {}).get(row)
                if pre is None or col not in pre or not want.isdigit():
                    res.append((False, "%s %s: %s needs a number and the row in %s" % (rtr, row, c, snap)))
                    continue
                try:
                    got = int(vals[col]) - int(pre[col])
                except ValueError:
                    res.append((False, "%s %s: %s is not a number" % (rtr, row, col)))
                    continue
                want = int(want)
                ok = {"=": got == want, ">": got > want, ">=": got >= want, "<": got < want, "<=": got <= want}[op]
                res.append((ok, "%s %s %s grew %s%d since %s (grew %d)" % (rtr, row, col, op, want, snap, got)))
                continue
            if not want.isdigit():
                if op != "=":
                    res.append((False, "%s %s: bad condition %s" % (rtr, row, c)))
                    continue
                ok = vals[col] == want
                res.append((ok, "%s %s %s=%s (got %s)" % (rtr, row, col, want, vals[col])))
                continue
            want = int(want)
            try:
                got = int(vals[col])
            except ValueError:
                res.append((False, "%s %s: %s is not a number: %s" % (rtr, row, col, vals[col])))
                continue
            ok = {"=": got == want, ">": got > want, ">=": got >= want, "<": got < want, "<=": got <= want}[op]
            res.append((ok, "%s %s %s%s%d (got %d)" % (rtr, row, col, op, want, got)))
    return name, res


def pot_of_test(tst, base):
    with open(tst) as f:
        for ln in f:
            if ln.startswith("output ") and ln.strip().endswith(".pot"):
                return os.path.normpath(os.path.join(base, ln.split(None, 1)[1].strip()))
    return None


def main(argv):
    base = "src"
    pots = []
    tests = []
    direct = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--base":
            base = argv[i + 1]
            i += 2
            continue
        if a == "--pot":
            direct = True
            i += 1
            continue
        if direct:
            pots.append(a)
        else:
            tests.append(a)
        i += 1
    failed = 0
    total = 0
    for t in tests:
        p = pot_of_test(t, base)
        if p is None:
            continue
        if not os.path.exists(p):
            print("FAIL %s: counters file %s missing" % (os.path.basename(t), p))
            failed += 1
            total += 1
            continue
        pots.append(p)
    for p in pots:
        name, res = check_pot(p)
        bad = [r for r in res if not r[0]]
        total += 1
        if bad:
            failed += 1
        print("%s %s: %d checks, %d failed" % ("FAIL" if bad else "ok  ", name, len(res), len(bad)))
        for ok, txt in res:
            print("    %s %s" % ("ok  " if ok else "FAIL", txt))
    print("pot counters: %d tests, %d failed" % (total, failed))
    return 1 if failed or total == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
