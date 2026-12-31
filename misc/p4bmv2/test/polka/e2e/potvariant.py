#!/usr/bin/env python3
"""Derive a variant of a p4lang-polkapot test for the BMv2 end-to-end lab (issue #61, B3).

usage: potvariant.py <variant>[+t6] <in.tst> <out.tst>

  crc32c  the test unchanged (algorithm 0x01, as committed in cfg/)
  rb      every proof of transit with crc4ever-crc32c-rb (0x02, route-bound seed):
            - interfaces accept crc4ever-crc32c-rb only ("polka pot" lines);
            - every pot-profile gets "algorithm crc4ever-crc32c-rb" after its id, on the
              headends and on the verifiers;
            - the expected install keys name algorithm 02 instead of 01;
            - the .pot and .pcap files the test writes get the suffix -rb.
          No other line changes: the topology, the tunnels, the pings and every counter
          expectation stay those of the committed test.
  nopot   the test unchanged, for a dataplane run without --pot (it announces no proof of
          transit): the expectations on r1 that need an offload (installed entries,
          dataplane counters) become expectations that no entry and no dataplane row
          exists, and the dataplane answers nothing (ok=0); the verifiers' expectations (r3,
          r4) stay. The .pot file gets -nopot.

  +t6     (p4lang-polkapot02 only, before the variant) an IPv6 twin of the transit tunnel:
          r3 tun16 to 4321::104 through the domain of r1 (BMv2), headend profile ht6 (id 202),
          verified by r4 (profile pt6, path 4321::101 4321::104) on 4321::214, with a ping
          next to every ping to 2.2.2.214 and the expectation that pt6 passes. The committed
          test's transit tunnel carries IPv4 only.

The cfg/ tests themselves are not changed: they run with the C dataplanes in CI.
"""


def t6(text):
    """add the IPv6 transit tunnel to p4lang-polkapot02"""
    def once(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise SystemExit('+t6: anchor not found once: ' + old.splitlines()[0])
        text = text.replace(old, new)
    once('pot-profile ht\n id 201\n exit\n', 'pot-profile ht\n id 201\n exit\npot-profile ht6\n id 202\n exit\n')
    i = text.index('int tun15\n')
    j = text.index(' exit\n', i) + len(' exit\n')
    text = text[:j] + ('int tun16\n tun sou lo0\n tun dest 4321::104\n tun domain 4321::101\n tun vrf v1\n'
                       ' tun mod polka\n tun pot-profile ht6\n vrf for v1\n ipv6 addr 1234:17::2 ffff:ffff::\n exit\n') + text[j:]
    once('ipv4 route v1 2.2.2.214 255.255.255.255 1.1.17.1\n',
         'ipv4 route v1 2.2.2.214 255.255.255.255 1.1.17.1\n'
         'ipv6 route v1 4321::214 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:17::1\n')
    once(' ipv4 addr 2.2.2.214 255.255.255.255\n',
         ' ipv4 addr 2.2.2.214 255.255.255.255\n ipv6 addr 4321::214 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n')
    once('pot-profile pt\n id 201\n vrf v1\n path 2.2.2.101 2.2.2.104\n exit\n',
         'pot-profile pt\n id 201\n vrf v1\n path 2.2.2.101 2.2.2.104\n exit\n'
         'pot-profile pt6\n id 202\n vrf v1\n path 4321::101 4321::104\n exit\n')
    out = []
    for ln in text.split('\n'):
        out.append(ln)
        if ln.startswith('r3 tping 100 10 2.2.2.214 '):
            out.append(ln.replace('2.2.2.214', '4321::214'))
        if ln.startswith('pot-expect r4 pt '):
            out.append(ln.replace('pot-expect r4 pt ', 'pot-expect r4 pt6 '))
        if ln.startswith('pot-test '):
            out[-1] = ln + '-t6'
    text = '\n'.join(out)
    return re.sub(r'(\.\./binTmp/p4lang-polkapot\d+)(\S*?)\.(pot|pcap)\b', r'\1\2-t6.\3', text)
import re
import sys

variant, src, dst = sys.argv[1:4]
text = open(src).read()
if variant.endswith('+t6'):
    variant = variant[:-3]
    text = t6(text)
lines = text.splitlines()
if variant == 'crc32c':
    out = lines
elif variant == 'rb':
    out, in_prof = [], False
    for ln in lines:
        if re.match(r'^ polka pot crc4ever-crc32c$', ln):
            ln = ' polka pot crc4ever-crc32c-rb'
        if re.match(r'^pot-profile \S+$', ln):
            in_prof = True
        elif in_prof and re.match(r'^ id \d+$', ln):
            out.append(ln)
            out.append(' algorithm crc4ever-crc32c-rb')
            in_prof = False
            continue
        elif not ln.startswith(' '):
            in_prof = False
        if ln.startswith('pot-expect '):
            ln = re.sub(r'\b(pot(?:prof|route[46]):\d+:\d+:)01:', r'\g<1>02:', ln)
        if ln.startswith('pot-test '):
            ln += '-rb'
        ln = re.sub(r'(\.\./binTmp/p4lang-polkapot\d+)(\S*?)\.(pot|pcap)\b', r'\1\2-rb.\3', ln)
        out.append(ln)
    if sum(1 for ln in out if ln == ' algorithm crc4ever-crc32c-rb') == 0:
        raise SystemExit('no pot-profile found in ' + src)
    if any('crc4ever-crc32c' in ln and 'crc32c-rb' not in ln and not ln.startswith('!') for ln in out):
        raise SystemExit('a crc4ever-crc32c line was left unchanged in ' + src)
elif variant == 'nopot':
    out = []
    for ln in lines:
        m = re.match(r'^pot-expect r1 (pot(?:port|prof|route[46]):\S+) state=installed$', ln)
        if m:
            ln = 'pot-expect r1 !' + m.group(1)
        elif re.match(r'^pot-expect r1 (port|prof):\S+ ', ln):
            ln = 'pot-expect r1 !' + ln.split()[2]
        elif re.match(r'^pot-expect r1 p4 ', ln):
            # no proof of transit message is sent to a dataplane that announces none: no answer
            ln = re.sub(r' ok=\S+', ' ok=0', ln)
        if ln.startswith('pot-test '):
            ln += '-nopot'
        ln = re.sub(r'(\.\./binTmp/p4lang-polkapot\d+)(\S*?)\.(pot|pcap)\b', r'\1\2-nopot.\3', ln)
        out.append(ln)
else:
    raise SystemExit('unknown variant ' + variant)
open(dst, 'w').write('\n'.join(out) + '\n')
