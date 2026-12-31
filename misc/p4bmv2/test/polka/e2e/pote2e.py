#!/usr/bin/env python3
"""Check the BMv2 port captures of an end-to-end proof of transit run (issue #61, B3).

usage: pote2e.py [--json OUT] PLAN[-t6][-rb] LAB

LAB holds cap/eth<N>-in.pcap and cap/eth<N>-out.pcap, taken inside the dp node with tcpdump
(dp-capture.sh): "in" is what BMv2 was given on that interface, "out" what BMv2 sent. eth2 is
the CPU port to the controller r1, eth3..eth6 are ports 1..4 to r3..r6. LAB/marks.txt holds
"measured <unix time>" and "measured-end <unix time>": the measured phase of the test script
(run_script.py, from the first "clear polka pot counters" to the end of the script), and
"outage <phase> <start> <end>" for every window resilience.py held the dataplane without a
live controller lease, and "active <phase> <start> <end>" for the part of a partition before
the idle timeout (issue #66), where PoT is still active: there every packet to a protected
destination must leave with its proof.

Every value is recomputed with misc/pot/potref.py, which shares no code with forwarder.py,
router.p4 or the Java implementation. For every proof of transit frame (0x88b5) BMv2 sent on
a data port:
  - transit (BMv2 was given the same packet, same inner bytes, as 0x88b5 on another port,
    with a routeID that does not decode to 0 at BMv2): routeID, profile, algorithm and epoch
    unchanged, TTL one less, the routeID decodes at BMv2 (node 1) to the node behind the
    port it left on, and the proof is potref.hop(received proof, POLY[1], that node);
  - headend (otherwise; also a packet BMv2 received as egress, verified and routed into
    one of its own proof of transit routes): the proof is potref.seed(alg, profile,
    routeID), the routeID decodes to 0 (egress) at the node behind the port, and the header
    is not the one BMv2 received as egress (same profile and routeID): an egress never
    sends a received header on.
Every 0x88b5 frame must carry the algorithm of the plan.
From the measured mark on: no polka or proof of transit frame on the CPU port in either
direction (the controller neither handled nor produced any: no Java fallback), unless the plan
expects the software path; and no packet to a negative destination of the plan reached the
CPU port or left a data port (dropped by BMv2).
A protected destination of the plan is named with the port on which its proof of transit
segment leaves BMv2: the port to the verifier for a BMv2 headend or transit, the CPU port (eth2)
when BMv2 is the egress and the controller owns the destination. (The same destination may
cross BMv2 as plain PolKA elsewhere before it enters the segment: in polkapot01 r6 reaches
r3 through r5, whose tunnel to r1 ends at BMv2, which is the headend.)
In every outage window: no packet to a protected destination left BMv2 on its segment port,
in any form (plain, polka or proof of transit): protected traffic is dropped, never forwarded
without its proof.
At any time of the run (startup, measured phase, outages, reconnection and the routing that
follows it): a packet to a protected destination leaves its data segment port only as proof
of transit.

PLAN is a name from PLANS below. Exit 1 on any problem.
"""
import ipaddress
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../../../pot'))
import potref  # noqa: E402

DP = 1                                   # polka index of the BMv2 node (r1's sdn ports: polka enable 1)
PORT_NODE = {'eth3': 3, 'eth4': 4, 'eth5': 5, 'eth6': 6}
DATA = sorted(PORT_NODE)
CPU = 'eth2'

# kinds: the frame kinds BMv2 must have produced in the measured phase (at least one each)
# software: the plan expects proof of transit on the CPU port (no offload); then the check is
#           the reverse: such frames must exist, and BMv2 must have produced none itself
PLANS = {
    'polkapot01': dict(kinds=['headend4', 'headend6'], negatives=[], software=False,
                       protected={'2.2.2.203': 'eth3', '4321::203': 'eth3'}),
    'polkapot02': dict(kinds=['headend4', 'headend6', 'transit4', 'egress4', 'egress6'],
                       negatives=['2.2.2.211', '2.2.2.212'], software=False,
                       protected={'2.2.2.203': 'eth3', '4321::203': 'eth3', '2.2.2.214': 'eth4', '2.2.2.201': CPU}),
    'polkapot03': dict(kinds=[], negatives=[], software=True, protected={}),
    # ADR-0009: with the pot tunnels shut and covering routes present, the protected destinations
    # are punted to Java by their guard and never leave as plain ip (phase 1 ran this plan with
    # gap=True, the frames of the gap expected; phase 2 made them problems again); guard: the
    # punts of the protected destinations on the CPU port are expected, at least one, and Java
    # must send none of them on
    'polkapot04': dict(kinds=['headend4', 'headend6'], negatives=[], software=False,
                       protected={'2.2.2.203': 'eth3', '4321::203': 'eth3'}, guard=True),
    'nopot01': dict(kinds=[], negatives=[], software=True, protected={}),
    # without --pot BMv2 hands plain PolKA on the protected route to Java, which drops it
    # (r1 counts missing): a negative destination on the CPU port is the behaviour of before B2
    'nopot02': dict(kinds=[], negatives=[], software=True, protected={}),
    'nopot03': dict(kinds=[], negatives=[], software=True, protected={}),
}


def read_pcap(path):
    if not os.path.exists(path):
        return
    with open(path, 'rb') as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = struct.unpack('<I', hdr[:4])[0]
        end = '<' if magic in (0xa1b2c3d4, 0xa1b23c4d) else '>'
        nano = magic in (0xa1b23c4d, 0x4d3cb2a1)
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = struct.unpack(end + 'IIII', h)
            data = f.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), data


def parse(data, cpu=False):
    """returns dict(kind=polka|pot|ip|other, ...) from the ethernet header on; on the CPU
    port the frame starts with router.p4's 4 byte cpu header"""
    if cpu:
        data = data[4:]
    if len(data) < 14:
        return dict(kind='other')
    et = struct.unpack('!H', data[12:14])[0]
    p = data[14:]
    r = dict(kind='other', et=et)
    if et == 0x8842 and len(p) >= 20:
        r.update(kind='polka', ttl=p[1], proto=struct.unpack('!H', p[2:4])[0], rid=p[4:20], inner=p[20:])
    elif et == 0x88b5 and len(p) >= 32:
        r.update(kind='pot', ttl=p[1], proto=struct.unpack('!H', p[2:4])[0], rid=p[4:20],
                 potver=p[20] >> 4, alg=p[21], plen=p[22], epoch=p[23],
                 profile=struct.unpack('!I', p[24:28])[0], proof=struct.unpack('!I', p[28:32])[0],
                 inner=p[32:])
    elif et in (0x0800, 0x86dd):
        r.update(kind='ip', proto=et, inner=p)
    if 'inner' in r:
        r['dst'] = inner_dst(r['proto'], r['inner'])
    return r


def inner_dst(proto, inner):
    try:
        if proto == 0x0800 and len(inner) >= 20:
            return str(ipaddress.IPv4Address(inner[16:20]))
        if proto == 0x86dd and len(inner) >= 40:
            return str(ipaddress.IPv6Address(inner[24:40]))
    except ValueError:
        pass
    return None


def ident(r):
    """the packet behind the polka/pot headers: inner header and the start of its payload,
    without the fields a router changes on the way (none: BMv2 does not touch the inner packet
    in transit)"""
    return (r['proto'], bytes(r['inner'][:64]))


def main(argv):
    out_json = None
    if argv[:1] == ['--json']:
        out_json, argv = argv[1], argv[2:]
    plan_name, lab = argv
    base = plan_name.replace('-rb', '').replace('-crc32c', '').replace('-t6', '')
    plan = dict(PLANS[base])
    if '-t6' in plan_name:
        # potvariant.py +t6: the IPv6 twin of the transit tunnel, r3 to 4321::214 on r4
        plan['kinds'] = plan['kinds'] + ['transit6']
        plan['protected'] = dict(plan['protected'], **{'4321::214': 'eth4'})
    want_alg = 0x02 if plan_name.endswith('-rb') else 0x01
    measured, measured_end, outages, actives = None, None, [], []
    marks = os.path.join(lab, 'marks.txt')
    if os.path.exists(marks):
        for ln in open(marks):
            w = ln.split()
            if len(w) == 2 and w[0] == 'measured' and measured is None:
                measured = float(w[1])
            if len(w) == 2 and w[0] == 'measured-end' and measured_end is None:
                measured_end = float(w[1])
            if len(w) == 4 and w[0] == 'outage':
                outages.append((w[1], float(w[2]), float(w[3])))
            if len(w) == 4 and w[0] == 'active':
                actives.append((w[1], float(w[2]), float(w[3])))

    def in_measured(t):
        return (measured is None or t >= measured) and (measured_end is None or t <= measured_end)
    cap = os.path.join(lab, 'cap')
    frames = {}
    for ifc in DATA + [CPU]:
        for d in ('in', 'out'):
            frames[(ifc, d)] = [(t, parse(b, cpu=(ifc == CPU))) for t, b in read_pcap(os.path.join(cap, '%s-%s.pcap' % (ifc, d)))]
    problems, rows, seen = [], {}, {k: 0 for k in ('headend4', 'headend6', 'transit4', 'transit6', 'egress4', 'egress6')}

    def row(key, ok):
        n = rows.setdefault(key, [0, ok])
        n[0] += 1

    # the packets BMv2 was given as proof of transit, by inner identity
    given = {}
    for ifc in DATA:
        for t, r in frames[(ifc, 'in')]:
            if r['kind'] == 'pot':
                given.setdefault(ident(r), []).append((t, ifc, r))
                if r['alg'] != want_alg:
                    problems.append('%s in: algorithm %02x, plan %02x' % (ifc, r['alg'], want_alg))
    # proof of transit frames the controller sent through the CPU port (software headend)
    from_cpu = set(ident(r) for t, r in frames[(CPU, 'in')] if r['kind'] == 'pot')
    software_out = 0
    for ifc in DATA:
        for t, r in frames[(ifc, 'out')]:
            if r['kind'] not in ('pot', 'polka'):
                continue
            if r['kind'] == 'pot' and ident(r) in from_cpu:
                # built by Java, only forwarded by BMv2 from the CPU port: its proof is checked too
                exp = potref.seed(r['alg'], r['profile'], r['rid'])
                ok = r['proof'] == exp and r['alg'] == want_alg
                row(('java', 'cpu>' + ifc, r['profile'], '%02x' % r['alg'], r['rid'].hex(), '-',
                     '%08x' % r['proof'], '%08x' % exp, str(r['ttl'])), ok)
                if not ok:
                    problems.append('java headend frame on %s with a wrong proof' % ifc)
                if in_measured(t):
                    software_out += 1
                continue
            if r['kind'] != 'pot':
                continue
            if r['alg'] != want_alg:
                problems.append('%s out: algorithm %02x, plan %02x' % (ifc, r['alg'], want_alg))
            nxt = PORT_NODE[ifc]
            near = [g for g in given.get(ident(r), []) if g[1] != ifc and abs(g[0] - t) < 1.0]
            cand = [g for g in near if potref.decode(g[2]['rid'], DP) != 0]
            if cand:
                gt, gifc, g = cand[-1]
                dec = potref.decode(g['rid'], DP)
                exp = potref.hop(g['proof'], potref.POLYS[DP], dec)
                ok = (r['rid'] == g['rid'] and r['profile'] == g['profile'] and r['alg'] == g['alg']
                      and r['epoch'] == g['epoch'] and r['ttl'] == g['ttl'] - 1 and dec == nxt
                      and r['proof'] == exp)
                key = ('transit', gifc + '>' + ifc, r['profile'], '%02x' % r['alg'], r['rid'].hex(),
                       '%08x' % g['proof'], '%08x' % r['proof'], '%08x' % exp, '%d>%d' % (g['ttl'], r['ttl']))
                row(key, ok)
                if not ok:
                    problems.append('transit %s: %s' % (key[1], key))
                if in_measured(t):
                    seen['transit4' if r['proto'] == 0x0800 else 'transit6'] += 1
            else:
                exp = potref.seed(r['alg'], r['profile'], r['rid'])
                resent = [g for g in near if g[2]['profile'] == r['profile'] and g[2]['rid'] == r['rid']]
                if resent:
                    problems.append('egress header sent on: profile %d routeid %s on %s' % (r['profile'], r['rid'].hex(), ifc))
                ok = (r['proof'] == exp and potref.decode(r['rid'], nxt) == 0 and r['potver'] == 1 and r['plen'] == 4
                      and not resent)
                key = ('headend', '>' + ifc, r['profile'], '%02x' % r['alg'], r['rid'].hex(), '-',
                       '%08x' % r['proof'], '%08x' % exp, str(r['ttl']))
                row(key, ok)
                if not ok:
                    problems.append('headend %s: %s' % (ifc, key))
                if in_measured(t):
                    seen['headend4' if r['proto'] == 0x0800 else 'headend6'] += 1
    for ident_, lst in given.items():
        for t, ifc, g in lst:
            if potref.decode(g['rid'], DP) != 0:
                continue
            key = ('egress', ifc + '>', g['profile'], '%02x' % g['alg'], g['rid'].hex(), '%08x' % g['proof'],
                   '-', '-', str(g['ttl']))
            row(key, True)
            if in_measured(t):
                seen['egress4' if g['proto'] == 0x0800 else 'egress6'] += 1
    # the CPU port and the negatives, in the measured phase
    cpu_pot = 0
    guard_punt = 0
    for d in ('in', 'out'):
        for t, r in frames[(CPU, d)]:
            if not in_measured(t):
                continue
            if r['kind'] in ('pot', 'polka'):
                if plan.get('guard') and d == 'out' and r.get('dst') in plan['protected']:
                    # punted by the guard of a protected destination (ADR-0009)
                    guard_punt += 1
                    continue
                cpu_pot += 1
            if r.get('dst') in plan['negatives']:
                problems.append('negative %s reached the CPU port (%s)' % (r['dst'], d))
    for ifc in DATA:
        for t, r in frames[(ifc, 'out')]:
            if in_measured(t) and r.get('dst') in plan['negatives']:
                problems.append('negative %s left %s' % (r['dst'], ifc))
    unprotected = 0
    for ifc in DATA:
        for t, r in frames[(ifc, 'out')]:
            if plan['protected'].get(r.get('dst')) == ifc and r['kind'] != 'pot':
                unprotected += 1
                if not plan.get('gap'):
                    problems.append('%s to protected %s left %s at %.3f without proof of transit' % (r['kind'], r['dst'], ifc, t))
    if plan.get('gap') and unprotected == 0:
        problems.append('the plan records the gap of ADR-0009 (covering routes), but no packet to a protected '
                        'destination left without proof of transit')
    outage_rows = []
    for phase, t0, t1 in outages:
        leaked = 0
        for ifc in DATA + [CPU]:
            for t, r in frames[(ifc, 'out')]:
                if t0 <= t <= t1 and plan['protected'].get(r.get('dst')) == ifc:
                    leaked += 1
                    problems.append('outage %s: %s %s to %s left %s' % (phase, r['kind'], '%.3f' % t, r['dst'], ifc))
        given_n = sum(1 for ifc in DATA for t, r in frames[(ifc, 'in')] if t0 <= t <= t1 and r.get('dst') in plan['protected'])
        outage_rows.append((phase, t1 - t0, given_n, leaked))
    # partition before the idle timeout (issue #66): PoT still active, so protected traffic
    # is forwarded, and every such packet must carry its proof
    active_rows = []
    for phase, t0, t1 in actives:
        with_pot, without = 0, 0
        for ifc in DATA:
            for t, r in frames[(ifc, 'out')]:
                if t0 <= t <= t1 and plan['protected'].get(r.get('dst')) == ifc:
                    if r['kind'] == 'pot':
                        with_pot += 1
                    else:
                        without += 1
                        problems.append('active %s: %s %.3f to %s left %s without proof of transit' % (phase, r['kind'], t, r['dst'], ifc))
        given_n = sum(1 for ifc in DATA for t, r in frames[(ifc, 'in')] if t0 <= t <= t1 and r.get('dst') in plan['protected'])
        active_rows.append((phase, t1 - t0, given_n, with_pot, without))
    produced = seen['headend4'] + seen['headend6'] + seen['transit4'] + seen['transit6']
    if plan['software']:
        if cpu_pot == 0:
            problems.append('the plan expects the software path, but no polka or pot frame crossed the CPU port')
        if produced:
            problems.append('the plan expects no offload, but BMv2 produced %d pot frames itself' % produced)
    else:
        if cpu_pot:
            problems.append('%d polka or pot frames crossed the CPU port in the measured phase (Java fallback)' % cpu_pot)
        for k in plan['kinds']:
            if seen[k] == 0:
                problems.append('no %s frame in the measured phase' % k)
    if plan.get('guard'):
        if guard_punt == 0:
            problems.append('the plan expects the guard to punt protected destinations, but none was punted')
        if software_out:
            problems.append('Java sent on %d pot frames, none expected under the guard' % software_out)
    total_in = sum(len(v) for (i, d), v in frames.items() if d == 'in')
    if total_in == 0:
        problems.append('no capture')
    print('plan %s, algorithm %02x, measured from %s' % (plan_name, want_alg, measured))
    print('%-8s %-10s %-8s %-4s %-34s %-9s %-9s %-9s %-8s %-7s %s' % (
        'kind', 'ports', 'profile', 'alg', 'routeid', 'in proof', 'out proof', 'expected', 'ttl', 'frames', 'ok'))
    for key, (n, ok) in sorted(rows.items(), key=lambda x: tuple(str(y) for y in x[0])):
        print('%-8s %-10s %-8s %-4s %-34s %-9s %-9s %-9s %-8s %-7d %s' % (key + (n, 'ok' if ok else 'MISMATCH')))
    print('measured phase (inner ipv4/ipv6): headend %(headend4)d/%(headend6)d, transit %(transit4)d/%(transit6)d, '
          'egress %(egress4)d/%(egress6)d' % seen)
    print('measured phase: polka/pot frames on the CPU port %d; pot frames built by Java and sent on by BMv2 %d'
          % (cpu_pot, software_out))
    if plan.get('guard'):
        print('measured phase: packets to protected destinations punted by their guard (ADR-0009) %d' % guard_punt)
    print('whole run: packets to protected destinations sent on a data port without proof of transit %d%s'
          % (unprotected, ' (expected: the gap ADR-0009 phase 1 records)' if plan.get('gap') else ''))
    for phase, dur, given_n, leaked in outage_rows:
        print('outage %-12s %5.1f s: %d packets to protected destinations given to BMv2, %d sent on' % (phase, dur, given_n, leaked))
    for phase, dur, given_n, with_pot, without in active_rows:
        print('before the timeout, %-12s %5.1f s: %d packets to protected destinations given to BMv2, %d sent on with '
              'proof of transit, %d without' % (phase, dur, given_n, with_pot, without))
    for p in sorted(set(problems)):
        print('PROBLEM: ' + p)
    print('RESULT: %s' % ('ok' if not problems else '%d problems' % len(set(problems))))
    if out_json:
        json.dump(dict(plan=plan_name, alg=want_alg, seen=seen, cpu_pot=cpu_pot, problems=sorted(set(problems)),
                       outages=outage_rows, actives=active_rows, unprotected=unprotected,
                       rows=[list(k) + [n, ok] for k, (n, ok) in rows.items()]), open(out_json, 'w'), indent=1)
    return 0 if not problems else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
