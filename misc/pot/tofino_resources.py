#!/usr/bin/env python3
"""Resource summary of bf-p4c compiles of misc/p4bf (issue #17, stage T1).

usage: tofino_resources.py <compile output dir>...  (each made with bf-p4c -o <dir> --verbose 2)

For every directory: the target, whether a binary was built, the MAU stages used per gress
(from the assembly, so also for a program that does not fit), the stages the assembler
reported as needed when it refused the program, and the totals of pipe/logs/metrics.json
and mau.resources.log: SRAM, TCAM, map RAM, logical tables, exact and ternary crossbar
bytes, hash bits, gateways, VLIW instructions, stats and meter (stateful) ALUs, PHV
containers and latency. Prints one Markdown table, one row per directory.
"""
import json
import os
import re
import sys

STAGES = {'tofino': 12, 'tofino2': 20}
COLS = ['Hash Bit', 'Gateway', 'VLIW Instr', 'Stats ALU', 'Meter ALU']


def totals(log):
    """the Totals row of the first table of mau.resources.log, by column name"""
    if not os.path.exists(log):
        return {}
    head = None
    for line in open(log):
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if cells and cells[0] == 'Stage Number' and head is None:
            head = cells
        elif head and cells and cells[0] == 'Totals':
            return dict(zip(head, cells))
    return {}


def stages(bfa, gress):
    if not os.path.exists(bfa):
        return None
    found = [int(m) for m in re.findall(r'^stage (\d+) %s:' % gress, open(bfa).read(), re.M)]
    return max(found) + 1 if found else 0


def row(d):
    name = os.path.basename(os.path.normpath(d))
    pipe = os.path.join(d, 'pipe')
    m = {}
    mpath = os.path.join(pipe, 'logs', 'metrics.json')
    if os.path.exists(mpath):
        m = json.load(open(mpath))
    target = m.get('target') or ('tofino2' if os.path.exists(os.path.join(pipe, 'tofino2.bin')) else 'tofino')
    built = os.path.exists(os.path.join(pipe, target + '.bin'))
    log = d.rstrip('/') + '.log'
    need = ''
    if os.path.exists(log):
        r = re.search(r'supports up to (\d+) stages, using (\d+)', open(log).read())
        if r:
            need = r.group(2)
    ig = stages(os.path.join(pipe, 'bf_router.bfa'), 'ingress')
    eg = stages(os.path.join(pipe, 'bf_router.bfa'), 'egress')
    t = totals(os.path.join(pipe, 'logs', 'mau.resources.log'))
    mau = m.get('mau', {})
    phv = sum(x.get('containers_occupied', 0) for k in ('normal', 'tagalong') for x in m.get('phv', {}).get(k, []))
    lat = {x['gress']: x['cycles'] for x in mau.get('latency', [])}
    fit = 'yes' if built else ('no, needs %s' % need if need else 'no')
    return [name, target, fit, '%s/%s' % (ig, STAGES.get(target, '?')), str(eg), str(mau.get('srams', '')),
            str(mau.get('tcams', '')), str(mau.get('map_rams', '')), str(mau.get('logical_tables', ''))] + \
        [t.get(c, '') for c in COLS] + [str(mau.get('exact_crossbar_bytes', '')), str(mau.get('ternary_crossbar_bytes', '')),
                                        str(phv or ''), str(lat.get('ingress', ''))]


def main(dirs):
    head = ['compile', 'target', 'fits', 'ingress stages', 'egress stages', 'SRAM', 'TCAM', 'map RAM', 'tables'] + \
        COLS + ['exact xbar B', 'ternary xbar B', 'PHV containers', 'ingress latency']
    print('| ' + ' | '.join(head) + ' |')
    print('|' + '---|' * len(head))
    for d in dirs:
        print('| ' + ' | '.join(row(d)) + ' |')


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
