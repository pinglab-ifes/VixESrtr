#!/usr/bin/env python3
"""The outcomes of an end-to-end case, one line each, without the measured values: every ping
and dping of script.log (expected value and PASS or FAIL) and every failed counter check of
pot-expect.txt. run_pot_e2e.sh compares them, for a case without --pot that has a baseline in
nopot-baseline/<test>.txt, with the outcomes the dataplane of before B2 (integration/pot
d68ead118a) gave: same lines, same behaviour.

usage: outcomes.py <case dir>
"""
import os
import re
import sys

d = sys.argv[1]
out = []
for ln in open(os.path.join(d, 'script.log'), errors='replace'):
    ln = ln.rstrip()
    m = re.match(r'^(r\d+)\s+ping (.+?)\s+expected (\S+)\s+got\s+-?\d+%\s+(PASS|FAIL)$', ln)
    if m:
        out.append('ping %s %s expected %s %s' % m.groups())
        continue
    m = re.match(r'^(r\d+)\s+dping (.+?)\s+via (r\d+): .*\s(PASS|FAIL)$', ln)
    if m:
        out.append('dping %s %s via %s %s' % m.groups())
p = os.path.join(d, 'pot-expect.txt')
if os.path.exists(p):
    for ln in open(p, errors='replace'):
        m = re.match(r'^\s+FAIL (.+?)( \(got .*\))?$', ln.rstrip())
        if m:
            out.append('pot-expect FAIL ' + m.group(1))
print('\n'.join(out))
