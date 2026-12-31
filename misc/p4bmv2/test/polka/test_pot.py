#!/usr/bin/env python3
"""Proof of transit (CRC4EVER) on BMv2 with the full router.p4 (issue #61, stage B2).

Runs inside the test container (see run_pot.sh): simple_switch_grpc on veth ports 1, 2
and 64 (CPU), the real forwarder.py --polka --pot, and a scripted control plane that
sends freeRtr's p4lang messages, as Java does. Packets are sent and captured with scapy.

Sections:
  A  startup: CRC-32C programmed, lease running, tokens as validated
  B  message validation (ADR-0006 section 6): every bad field refused, nothing applied,
     a refused potroute leaves its prefix punted, never routed
  C  golden vectors (misc/forward/pot_vectors_crc4ever.txt): headend, transit and egress
     of both CRC4EVER algorithms, every verdict and reason, exact bytes where forwarded
  D  epoch change and legacy PolKA next to PoT
  E  stale state (ADR-0006 section 12.3): silent forwarder, kill -9, control connection
     closed, forwarder restart, switch restart; PoT never forwarded without a live lease,
     plain PolKA unaffected
  F  CRC programming failure: nothing announced or installed, PoT never forwarded
  G  idle timeout (issue #66): a control plane silent with the connection open closes PoT
     after --pot-idle seconds; keepalives and any other line keep it alive; reconnection
  H  ADR-0009 regression test 5 and the loss of the controller, with a covering route: a delete
     of another kind (myaddr4_del, droproute4_del, route4_del) on a potroute key, and
     potroute4_del on the controller's punt, malformed or not, are refused and counted
     (ownership-refused), the entry stays; the delete of the matching kind removes it; potroute4_del still removes the
     punt the forwarder installed for a refused potroute; a lost controller leaves each
     potroute key as a drop, never to the covering route. Phase 1 asserted the gap here

Usage: test_pot.py <pot_vectors_crc4ever.txt>
"""
import os, re, signal, socket, subprocess, sys, threading, time
from scapy.all import Ether, IP, IPv6, UDP, Raw, sendp, AsyncSniffer, conf
conf.verb = 0

VECTORS = sys.argv[1] if len(sys.argv) > 1 else 'pot_vectors_crc4ever.txt'
R1, R2 = '00:00:00:00:01:01', '00:00:00:00:02:01'
N1, N2 = '00:00:00:00:01:02', '00:00:00:00:02:02'
CLI = ['simple_switch_CLI', '--thrift-port', '9090']
PY = '/root/p4-python-venv/bin/python'
results = []
section = ''


def check(name, ok, detail=''):
    results.append((section, name, ok))
    print('%-70s %s %s' % (name, 'PASS' if ok else 'FAIL', detail), flush=True)


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def cli(cmd):
    r = subprocess.run(CLI, input=cmd + '\n', capture_output=True, text=True)
    return r.stdout


def entries(table):
    out = cli('table_num_entries ig_ctl.ig_ctl_polka.' + table)
    m = re.findall(r'RuntimeCmd:\s*(\d+)', out)
    return int(m[0]) if m else -1


def lease():
    m = re.findall(r'pot_lease\[0\]=\s*(\d+)', cli('register_read ig_ctl.ig_ctl_pot_lease.pot_lease 0'))
    return int(m[0]) if m else -1


# ---- processes: switch, forwarder, fake controller

class Controller:
    """the freeRtr side of one forwarder connection"""

    def __init__(self, srv):
        srv.settimeout(90)
        self.conn, _ = srv.accept()
        self.rf = self.conn.makefile('r')
        self.wf = self.conn.makefile('w')
        self.hello = []
        while True:
            line = self.rf.readline()
            if line == '':
                raise SystemExit('forwarder closed before nomore')
            line = line.strip()
            self.hello.append(line)
            if line == 'nomore':
                break
        self.caps = [l for l in self.hello if l.startswith('capabilities')][0].split()[1:]
        self.states = []
        self.counters = {}      # ('port', port) or ('prof', vrf, prof) -> (time, values)
        self.closed = False
        self.op = 100
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while True:
            try:
                line = self.rf.readline()
            except Exception:
                line = ''
            if line == '':
                self.closed = True
                return
            w = line.split()
            if not w:
                continue
            now = time.time()
            if w[0] == 'potstate':
                self.states.append((now, w[1:]))
            elif w[0] == 'potport_cnt':
                self.counters[('port', int(w[1]))] = (now, [int(x) for x in w[2:]])
            elif w[0] == 'potprof_cnt':
                self.counters[('prof', int(w[1]), int(w[2]))] = (now, [int(x) for x in w[3:]])

    def send(self, *lines):
        # the framing of the Java controller: servP4lang.sendLine ends every line with " \n"
        for l in lines:
            self.wf.write(l + ' \n')
        self.wf.flush()

    def send_raw(self, text):
        self.wf.write(text)
        self.wf.flush()

    def pot_raw(self, table, op, text, timeout=10):
        """as pot(), with the bytes of the line given as they are"""
        self.send_raw(text)
        t = time.time()
        while time.time() - t < timeout:
            for _, st in self.states:
                if st[0] == table and st[1] == str(op):
                    return st
            time.sleep(0.05)
        return None

    def nextop(self):
        self.op += 1
        return self.op

    def pot(self, table, line, timeout=10):
        """send a pot message whose first argument is the operation; return its potstate"""
        op = line.split()[1]
        self.send(line)
        t = time.time()
        while time.time() - t < timeout:
            for _, st in self.states:
                if st[0] == table and st[1] == op:
                    return st
            time.sleep(0.05)
        return None

    def report_after(self, key, t, timeout=8):
        end = time.time() + timeout
        while time.time() < end:
            v = self.counters.get(key)
            if v is not None and v[0] > t:
                return v[1]
            time.sleep(0.1)
        return None

    def close(self):
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        self.conn.close()


procs = {}


def start_switch():
    procs['sw'] = subprocess.Popen(['simple_switch_grpc', '-i', '1@veth1', '-i', '2@veth2', '-i', '64@vethcpu',
                                    '--thrift-port', '9090', '--no-p4', '--', '--grpc-server-addr', '127.0.0.1:9559'],
                                   stdout=open('/w/switch.log', 'a'), stderr=subprocess.STDOUT)
    for _ in range(60):
        if 'RuntimeCmd' in cli('show_ports'):
            return
        time.sleep(0.5)
    raise SystemExit('switch did not start')


def start_forwarder(extra=''):
    args = [PY, '-u', 'forwarder.py', '--polka', '--pot', '--freerouter_address', '127.0.0.1', '--freerouter_port', '9080']
    args += extra.split()
    procs['fw'] = subprocess.Popen(args, cwd='/w', stdout=open('/w/forwarder.log', 'a'), stderr=subprocess.STDOUT)
    return Controller(srv)


def stop(name, sig=signal.SIGTERM):
    p = procs.get(name)
    if p is None:
        return
    try:
        p.send_signal(sig)
        p.wait(timeout=10)
    except Exception:
        p.kill()
    procs.pop(name, None)


# ---- packets

def exchange(frame, wait=1.5):
    """send a frame on port 1, return the frames seen on port 2 and on the CPU port"""
    s2 = AsyncSniffer(iface='veth2p')
    sc = AsyncSniffer(iface='vethcpup')
    s2.start()
    sc.start()
    time.sleep(0.4)
    sendp(frame, iface='veth1p')
    time.sleep(wait)
    return [bytes(p) for p in s2.stop()], [bytes(p) for p in sc.stop()]


def raw(hexframe):
    """a vector frame (from the ethertype on) behind our MACs"""
    return Ether(bytes.fromhex(R1.replace(':', '') + N1.replace(':', '')) + bytes.fromhex(hexframe))


def verdict(out, cpu):
    if out:
        return 'forward'
    if cpu:
        return 'deliver'
    return 'drop'


# ---- the golden vectors

polys = {}
vectors = []
for line in open(VECTORS):
    w = line.split()
    if not w or w[0].startswith('#'):
        continue
    if w[0] == 'poly':
        polys[int(w[1])] = int(w[2], 16)
    elif w[0] == 'vector':
        f = dict(x.split('=', 1) for x in w[2:] if '=' in x)
        f['name'] = w[1]
        vectors.append(f)

POT_RID = '000000000000000000004003fff0401c'       # path 2 3 4
TRANSIT_N2 = next(v for v in vectors if v['name'] == 'v01-p1-transit-n2')
PLAIN_N2 = next(v for v in vectors if v['name'] == 'plain-transit-n2')


def base(c):
    c.send('portvrf_add 1 1', 'portvrf_add 2 1',
           'neigh4_add 4100 10.0.2.2 %s 1 %s 2' % (N2, R2), 'nhop2port_add 4100 2 2',
           'neigh6_add 4101 fe80::2 %s 1 %s 2' % (N2, R2), 'nhop2port_add 4101 2 2',
           # every address local, so a delivered packet goes to the CPU port; two halves, because
           # the forwarder cannot install a /0 over P4Runtime (an existing limitation)
           'myaddr4_add 0.0.0.0/1 -1 1', 'myaddr4_add 128.0.0.0/1 -1 1',
           'myaddr6_add ::/1 -1 1', 'myaddr6_add 8000::/1 -1 1', 'mylabel4_add 16 1', 'polkaown_add 0 1')
    for i in range(1, 10):
        c.send('polkaidx_add %d 1 4100' % i)
    time.sleep(2)


def node(c, n):
    c.send('polkapoly_add 1 %d' % polys[n])
    time.sleep(1.5)


def transit_ok(c, v=TRANSIT_N2):
    out, cpu = exchange(raw(v['in']))
    return any(o[12:].hex() == v['out'] for o in out), (len(out), len(cpu))


# ---- setup

for p in ('1', '2', 'cpu'):
    sh('ip link add veth%s type veth peer name veth%sp' % (p, p))
    for i in ('veth' + p, 'veth%sp' % p):
        open('/proc/sys/net/ipv6/conf/%s/disable_ipv6' % i, 'w').write('1')
        sh('ip link set %s up' % i)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 9080))
srv.listen(1)
start_switch()
c = start_forwarder()
time.sleep(2)

# ================================================================== A
section = 'A'
print('== A: startup', flush=True)
validated = re.search(r'^POT_VALIDATED = "(.*)"', open('/w/forwarder.py').read(), re.M).group(1).split()
pot_caps = [t for t in c.caps if t == 'pot' or t.startswith('pot-')]
check('A1 tokens announced are exactly POT_VALIDATED (%s)' % (' '.join(validated) or 'none'), pot_caps == validated, str(pot_caps))
log = open('/w/forwarder.log').read()
check('A2 hop calculation programmed with CRC-32C (Thrift confirmation)', 'programmed with CRC-32C' in log)
l1 = lease()
time.sleep(2.2)
l2 = lease()
check('A3 lease written and renewed by the forwarder', l1 > 0 and l2 > l1, '%d -> %d' % (l1, l2))
check('A4 no PoT entry before any message', [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])

# ================================================================== B
section = 'B'
print('== B: message validation', flush=True)
base(c)
node(c, 2)
R = POT_RID
bad = [
    ('potport', 'potport_add 0 1 01', 'bad-op'),
    ('potport', 'potport_add 007 1 01', 'bad-op'),
    ('potport', 'potport_add {op} -1 01', 'bad-port'),
    ('potport', 'potport_add {op} 1 01,03', 'bad-alg'),
    ('potport', 'potport_add {op} 1 1', 'bad-alg'),
    ('potport', 'potport_add {op} 1 01,', 'bad-alg'),
    ('potport', 'potport_add {op} 1 01 extra', 'bad-count'),
    ('potport', 'potport_add {op}  1 01', 'bad-port'),
    ('potport', 'potport_add {op} 1  01', 'bad-count'),
    ('potprof', 'potprof_add {op} x 101 01 0 enforce %s 9944875d' % R, 'bad-vrf'),
    ('potprof', 'potprof_add {op} 1 0 01 0 enforce %s 9944875d' % R, 'bad-profile'),
    ('potprof', 'potprof_add {op} 1 101 0A 0 enforce %s 9944875d' % R, 'bad-alg'),
    ('potprof', 'potprof_add {op} 1 101 10 0 enforce %s 9944875d' % R, 'unsupported-alg'),
    ('potprof', 'potprof_add {op} 1 101 01 256 enforce %s 9944875d' % R, 'bad-epoch'),
    ('potprof', 'potprof_add {op} 1 101 01 0 off %s 9944875d' % R, 'bad-policy'),
    ('potprof', 'potprof_add {op} 1 101 01 0 enforce %s 9944875d' % R[:-2], 'bad-routeid'),
    ('potprof', 'potprof_add {op} 1 101 01 0 enforce %s 9944875D' % R, 'bad-payload'),
    ('potprof', 'potprof_add {op} 1 101 01 0 enforce %s -' % R, 'bad-payload'),
    ('potprof', 'potprof_add {op} 1 101 01 0 enforce %s 9944875d x' % R, 'bad-count'),
    ('potroute4', 'potroute4_add {op} 10.9.9.0/33 4100 10.0.2.2 1 %s 101 01 0 static 00000000' % R, 'bad-prefix'),
    ('potroute4', 'potroute4_add {op} 10.9.9.0/24 x 10.0.2.2 1 %s 101 01 0 static 00000000' % R, 'bad-nexthop'),
    ('potroute4', 'potroute4_add {op} 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 random 00000000' % R, 'bad-mode'),
    ('potroute4', 'potroute4_add {op} 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 000000' % R, 'bad-payload'),
    ('potroute4', 'potroute4_add {op} 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000 x' % R, 'bad-count'),
    ('potroute6', 'potroute6_add {op} 2001:db8:9::/129 4101 fe80::2 1 %s 101 01 0 static 00000000' % R, 'bad-prefix'),
]
for table, line, reason in bad:
    op = c.nextop()
    st = c.pot(table, line.format(op=op))
    got = ' '.join(st[6:]) if st else 'no answer'
    check('B %-9s %-16s refused' % (table, reason), got == 'fail ' + reason, got)
check('B nothing installed after refused messages',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
inner = IP(src='10.0.1.2', dst='10.9.9.9', ttl=64) / UDP(sport=1, dport=2) / Raw(b'pot-b')
out, cpu = exchange(Ether(dst=R1, src=N1) / inner)
check('B refused potroute: prefix punted to the CPU (software path), not routed', not out and len(cpu) == 1,
      'port2=%d cpu=%d' % (len(out), len(cpu)))
st = c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
check('B valid potport accepted', st is not None and st[-1] == 'ok')
st = c.pot('potport', 'potport_add %d 1 01' % c.nextop())
check('B potport add on an existing port: accepted as a change', st is not None and st[-1] == 'ok')
# line framing: Java sends "<fields> \n" (send() above); a line ending without the blank, with
# \r\n, or with more blanks is the same message, as in the C engine
for name, end in (('without the trailing blank', '\n'), ('with \\r\\n', '\r\n'), ('with two trailing blanks', '  \n')):
    op = c.nextop()
    st = c.pot_raw('potport', op, 'potport_mod %d 1 01,02%s' % (op, end))
    check('B potport line %s accepted' % name, st is not None and st[-1] == 'ok', ' '.join(st) if st else 'no answer')

# ================================================================== C
section = 'C'
print('== C: golden vectors', flush=True)
cur_node = 2
c.send('potport_mod %d 1 01,02' % c.nextop())
prof_key = None
counts = {'total': 0, 'skipped': 0}
for v in vectors:
    counts['total'] += 1
    name = v['name']
    if v['role'] == 'headend':
        if not v['in'].startswith(('0800', '86dd')):
            print('skip %s: inner %s is not routed by this runner' % (name, v['in'][:4]))
            counts['skipped'] += 1
            continue
        afi = '4' if v['in'].startswith('0800') else '6'
        pfx, nh, hop = ('2.2.2.0/24', '10.0.2.2', 4100) if afi == '4' else ('4321::/16', 'fe80::2', 4101)
        op = c.nextop()
        st = c.pot('potroute' + afi, 'potroute%s_add %d %s %d %s 1 %s %s %s %s static %s' % (
            afi, op, pfx, hop, nh, v['routeid'], v['pid'], v['alg'], v['pepoch'], v['init']))
        out, cpu = exchange(raw(v['in']))
        exp = bytes.fromhex(v['out'])
        # the inner packet is routed (its TTL and checksum change) and so is the PolKA TTL:
        # compare the ethertype, the PolKA version, protocol and routeID, the PoT header and body
        good = st is not None and st[-1] == 'ok' and len(out) == 1
        if good:
            o = out[0][12:]
            good = o[0:3] == exp[0:3] and o[4:4 + 2 + 16 + 8 + 4] == exp[4:4 + 2 + 16 + 8 + 4]
        check('C %-34s headend' % name, good, 'port2=%d cpu=%d' % (len(out), len(cpu)))
        c.pot('potroute' + afi, 'potroute%s_del %d %s %d %s 1 %s %s %s %s static %s' % (
            afi, c.nextop(), pfx, hop, nh, v['routeid'], v['pid'], v['alg'], v['pepoch'], v['init']))
        continue
    n = int(v['node'])
    if n != cur_node:
        c.send('polkapoly_mod 1 %d' % polys[n])
        cur_node = n
        time.sleep(1.5)
    c.pot('potport', 'potport_mod %d 1 %s' % (c.nextop(), v['accept']))
    expected = v['reason']
    if prof_key is not None:
        c.pot('potprof', 'potprof_del %d 1 %s %s %s %s %s %s' % ((c.nextop(),) + prof_key))
        prof_key = None
    if v['pid'] != '-':
        if v['ppath'] == '-' or v['ppolicy'] == 'off':
            # Java never installs an unresolved profile or one that is off
            if v['in'].startswith('88b5'):
                expected = 'unknown-profile'
        else:
            prof_key = (v['pid'], v['palg'], v['pepoch'], v['ppolicy'], v['routeid'], v['verifier'])
            st = c.pot('potprof', 'potprof_add %d 1 %s %s %s %s %s %s' % ((c.nextop(),) + prof_key))
            if st is None or st[-1] != 'ok':
                check('C %-34s profile installed' % name, False, str(st))
                continue
    pid = int(v['pid']) if (v['pid'] != '-' and prof_key) else None
    # counters from reports computed after the configuration and after the packet: a report
    # received earlier may predate either (the forwarder reports every 2 s)
    t = time.time()
    before_port = c.report_after(('port', 1), t) or [0] * 5
    before_prof = (c.report_after(('prof', 1, pid), t) or [0] * 7) if pid else None
    out, cpu = exchange(raw(v['in']))
    got = verdict(out, cpu)
    t = time.time()
    after_port = c.report_after(('port', 1), t) or before_port
    after_prof = (c.report_after(('prof', 1, pid), t) or before_prof) if pid else None
    dport = [a - b for a, b in zip(after_port, before_port)]
    dprof = [a - b for a, b in zip(after_prof, before_prof)] if after_prof else [0] * 7
    reason = '?'
    if got == 'forward':
        reason = 'transit'
    elif dport[1]:
        reason = 'ttl-expired'
    elif dport[2]:
        reason = 'malformed'
    elif dport[3]:
        reason = 'unsupported'
    elif dport[4]:
        reason = 'unknown-profile'
    else:
        for i, r in enumerate(('pass', 'fail', 'route-mismatch', 'stale-epoch', 'alg-mismatch', 'missing')):
            if dprof[i]:
                reason = r
                break
    if reason == '?' and v['in'].startswith('8842') and got == 'deliver':
        reason = 'plain'
    if reason == '?' and v['in'].startswith('8842') and got == 'drop' and v['reason'] == 'ttl-expired':
        reason = 'ttl-expired'      # plain PolKA TTL expiry: dropped, as in Java, without a PoT counter
    good = got == v['result'] and reason == expected
    if good and got == 'forward':
        good = len(out) == 1 and out[0][12:].hex() == v['out']
    check('C %-34s %s/%s' % (name, got, reason), good, '' if good else 'expected %s/%s' % (v['result'], expected))
if prof_key is not None:
    c.pot('potprof', 'potprof_del %d 1 %s %s %s %s %s %s' % ((c.nextop(),) + prof_key))
print('golden vectors: %d, skipped %d' % (counts['total'], counts['skipped']))

# ================================================================== D
section = 'D'
print('== D: epoch change, legacy PolKA next to PoT', flush=True)
c.send('polkapoly_mod 1 %d' % polys[4])
time.sleep(1.5)
c.pot('potport', 'potport_mod %d 1 01,02' % c.nextop())
egress = next(v for v in vectors if v['name'] == 'v01-p1-egress-n4')
st = c.pot('potprof', 'potprof_add %d 1 101 01 0 enforce %s %s' % (c.nextop(), egress['routeid'], egress['verifier']))
out, cpu = exchange(raw(egress['in']))
check('D1 epoch 0 installed: epoch-0 packet delivered', verdict(out, cpu) == 'deliver')
st = c.pot('potprof', 'potprof_mod %d 1 101 01 1 enforce %s %s' % (c.nextop(), egress['routeid'], egress['verifier']))
out, cpu = exchange(raw(egress['in']))
after = c.report_after(('prof', 1, 101), time.time())
check('D2 epoch 1 acknowledged: epoch-0 packet dropped as stale-epoch', st[-1] == 'ok' and verdict(out, cpu) == 'drop' and after and after[3] >= 1,
      str(after))
epoch1 = bytearray(bytes.fromhex(egress['in']))
epoch1[2 + 20 + 3] = 1
out, cpu = exchange(raw(epoch1.hex()))
check('D3 epoch-1 packet delivered', verdict(out, cpu) == 'deliver')
check('D4 one profile entry for the two epochs (atomic change)', entries('tbl_pot_prof') == 1)
c.pot('potprof', 'potprof_del %d 1 101 01 1 enforce %s %s' % (c.nextop(), egress['routeid'], egress['verifier']))
c.send('polkapoly_mod 1 %d' % polys[2])
time.sleep(1.5)
ok, d = transit_ok(c, PLAIN_N2)
check('D5 plain PolKA transit forwarded with PoT enabled, bytes as in Java', ok, str(d))
ok, d = transit_ok(c)
check('D6 PoT transit forwarded, proof updated as in Java', ok, str(d))

# ================================================================== E
section = 'E'
print('== E: stale state (ADR-0006 section 12.3)', flush=True)
c.pot('potprof', 'potprof_add %d 1 101 01 0 enforce %s %s' % (c.nextop(), POT_RID, '9944875d'))
c.pot('potroute4', 'potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000' % (c.nextop(), POT_RID))
head = Ether(dst=R1, src=N1) / IP(src='10.0.1.2', dst='10.9.9.9', ttl=64) / UDP(sport=1, dport=2) / Raw(b'pot-e')


def headend_frames():
    out, cpu = exchange(head)
    return [o for o in out if o[12:14] == b'\x88\xb5'], [o for o in out if o[12:14] != b'\x88\xb5'], cpu


pot_out, plain_out, cpu = headend_frames()
check('E0 headend encapsulates with a live lease', len(pot_out) == 1 and not plain_out)

# E1 a silent forwarder (stopped, connection open): the lease expires on its own
os.kill(procs['fw'].pid, signal.SIGSTOP)
time.sleep(4)
ok, d = transit_ok(c)
check('E1 forwarder silent 4 s: PoT transit dropped', not ok and d == (0, 0), str(d))
pot_out, plain_out, cpu = headend_frames()
check('E1 forwarder silent: potroute traffic dropped, never sent plain', not pot_out and not plain_out and not cpu)
ok, d = transit_ok(c, PLAIN_N2)
check('E1 forwarder silent: plain PolKA still forwarded', ok, str(d))
check('E1 entries still on the switch: the lease is what disables them',
      entries('tbl_pot_port') == 1 and entries('tbl_pot_prof') == 1)
os.kill(procs['fw'].pid, signal.SIGCONT)
time.sleep(2)
ok, d = transit_ok(c)
check('E1 forwarder resumed: lease renewed, PoT transit forwarded again', ok, str(d))

# E2 kill -9 of the forwarder: no cleanup at all
procs['fw'].send_signal(signal.SIGKILL)
procs['fw'].wait()
procs.pop('fw')
t = time.time()
while not c.closed and time.time() - t < 5:
    time.sleep(0.1)
check('E2 kill -9: the controller sees the connection close', c.closed)
time.sleep(4)
ok, d = transit_ok(c)
check('E2 kill -9, 4 s later: PoT transit dropped', not ok and d == (0, 0), str(d))
pot_out, plain_out, cpu = headend_frames()
check('E2 kill -9: potroute traffic dropped, never sent plain', not pot_out and not plain_out and not cpu)
ok, d = transit_ok(c, PLAIN_N2)
check('E2 kill -9: plain PolKA still forwarded', ok, str(d))

# E3 a new forwarder: the stale entries are gone before anything is announced or installed
c.close()
c = start_forwarder()
check('E3 restart: no PoT entry left from the killed session',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
time.sleep(1.5)
check('E3 restart: lease running again', lease() > 0)
base(c)
node(c, 2)
ok, d = transit_ok(c)
check('E3 restart, before potport: PoT transit not forwarded', not ok, str(d))
c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
ok, d = transit_ok(c)
check('E3 restart, reinstalled: PoT transit forwarded', ok, str(d))

# E4 the control connection closes: the forwarder removes everything and exits
c.pot('potprof', 'potprof_add %d 1 101 01 0 enforce %s %s' % (c.nextop(), POT_RID, '9944875d'))
c.pot('potroute4', 'potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000' % (c.nextop(), POT_RID))
c.close()
try:
    procs['fw'].wait(timeout=10)
    exited = True
except Exception:
    exited = False
procs.pop('fw', None)
check('E4 connection closed: the forwarder exits', exited)
check('E4 connection closed: lease expired at once', lease() == 0, str(lease()))
check('E4 connection closed: every PoT entry removed',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
ok, d = transit_ok(c)
check('E4 connection closed: PoT transit dropped at once', not ok, str(d))
pot_out, plain_out, cpu = headend_frames()
check('E4 connection closed: no potroute traffic, never plain', not pot_out and not plain_out)
log = open('/w/forwarder.log').read()
check('E4 forwarder logged the shutdown', 'control connection lost, removing proof of transit state' in log)

# E5 the switch restarts under a running forwarder
c = start_forwarder()
base(c)
node(c, 2)
c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
stop('sw', signal.SIGKILL)
t = time.time()
while not c.closed and time.time() - t < 10:
    time.sleep(0.1)
check('E5 switch killed: the forwarder notices and closes the connection', c.closed, '%.1f s' % (time.time() - t))
try:
    procs['fw'].wait(timeout=10)
except Exception:
    procs['fw'].kill()
procs.pop('fw', None)
c.close()
start_switch()
check('E5 switch restarted: no lease (no program loaded yet, so no register)', lease() <= 0, str(lease()))
c = start_forwarder()
check('E5 switch restarted: no PoT entry before reinstallation',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
base(c)
node(c, 2)
c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
ok, d = transit_ok(c)
check('E5 switch restarted, reinstalled: PoT transit forwarded', ok, str(d))
c.close()
try:
    procs['fw'].wait(timeout=10)
except Exception:
    procs['fw'].kill()
procs.pop('fw', None)

# ================================================================== G
section = 'G'
print('== G: idle timeout (issue #66)', flush=True)
IDLE = 6


def pot_session(c):
    base(c)
    node(c, 2)
    c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
    c.pot('potprof', 'potprof_add %d 1 101 01 0 enforce %s %s' % (c.nextop(), POT_RID, '9944875d'))
    c.pot('potroute4', 'potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000' % (c.nextop(), POT_RID))


def end_session(c):
    c.close()
    try:
        procs['fw'].wait(timeout=10)
    except Exception:
        procs['fw'].kill()
    procs.pop('fw', None)


# G1 the value is checked before anything starts
r = subprocess.run([PY, 'forwarder.py', '--polka', '--pot', '--pot-idle', '2'], cwd='/w',
                   capture_output=True, text=True, timeout=30)
check('G1 --pot-idle below the minimum refused at startup', r.returncode != 0 and 'at least' in r.stdout, r.stdout[-80:])

# G2 keepalives below the timeout keep the session for more than twice the timeout
log0 = len(open('/w/forwarder.log').read())
c = start_forwarder('--pot-idle %d' % IDLE)
pot_session(c)
check('G2 idle timeout announced in the log', 'pot: idle timeout %d s' % IDLE in open('/w/forwarder.log').read()[log0:])
end = time.time() + 2.5 * IDLE
while time.time() < end:
    c.send('keepalive')
    time.sleep(2)
check('G2 keepalives every 2 s for %.0f s: forwarder still connected' % (2.5 * IDLE), not c.closed and procs['fw'].poll() is None)
ok, d = transit_ok(c)
check('G2 keepalives: PoT transit still forwarded', ok, str(d))
pot_out, plain_out, cpu = headend_frames()
check('G2 keepalives: potroute traffic still encapsulated', len(pot_out) == 1 and not plain_out)

# G3 any line counts, not only keepalive (a busy controller sends no keepalive in between)
end = time.time() + 2 * IDLE
while time.time() < end:
    c.send('portvrf_add 1 1')
    time.sleep(2)
check('G3 other lines every 2 s for %d s: forwarder still connected' % (2 * IDLE), not c.closed and procs['fw'].poll() is None)

# G4 silent partition: the controller stops sending, the socket stays open
last = time.time()
c.send('keepalive')
while not c.closed and time.time() - last < IDLE + 10:
    time.sleep(0.1)
took = time.time() - last
check('G4 silent controller: the forwarder closes the connection after the timeout',
      c.closed and IDLE <= took <= IDLE + 3, '%.1f s for a timeout of %d s' % (took, IDLE))
try:
    procs['fw'].wait(timeout=10)
    exited = True
except Exception:
    exited = False
procs.pop('fw', None)
check('G4 silent controller: the forwarder exits', exited)
check('G4 silent controller: lease expired at once', lease() == 0, str(lease()))
check('G4 silent controller: every PoT entry removed',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
time.sleep(1.5)
check('G4 silent controller: the lease is not renewed afterwards', lease() == 0, str(lease()))
ok, d = transit_ok(c)
check('G4 silent controller: PoT transit dropped', not ok and d == (0, 0), str(d))
pot_out, plain_out, cpu = headend_frames()
check('G4 silent controller: potroute traffic dropped, never sent plain', not pot_out and not plain_out)
ok, d = transit_ok(c, PLAIN_N2)
check('G4 silent controller: plain PolKA still forwarded', ok, str(d))
log = open('/w/forwarder.log').read()[log0:]
check('G4 forwarder logged the idle timeout and the shutdown',
      'idle timeout %d s)' % IDLE in log and 'control connection lost, removing proof of transit state' in log)
c.close()

# G5 reconnection: a new forwarder, the controller reinstalls, PoT works again
c = start_forwarder('--pot-idle %d' % IDLE)
check('G5 reconnection: PoT tokens announced again', 'pot-crc4ever-crc32c' in c.caps)
pot_session(c)
ok, d = transit_ok(c)
check('G5 reconnection, reinstalled: PoT transit forwarded', ok, str(d))
pot_out, plain_out, cpu = headend_frames()
check('G5 reconnection: potroute traffic encapsulated again', len(pot_out) == 1 and not plain_out)
end_session(c)

# G6 the default applies without the option
log0 = len(open('/w/forwarder.log').read())
c = start_forwarder()
time.sleep(1)
check('G6 default idle timeout %d s' % 100, 'pot: idle timeout 100 s' in open('/w/forwarder.log').read()[log0:])
end_session(c)

# ================================================================== H
section = 'H'
print('== H: ownership of a key and control loss with a covering route (ADR-0009 phase 3)', flush=True)
# 10.9.0.0/16 covers the protected 10.9.9.0/24 by plain ip to the same neighbour; every
# address is local otherwise (base), so a frame that no route takes goes to the CPU port.
# Each case starts from an empty switch and a new forwarder. Phase 1 recorded the gap with
# this section (docs/research/pot/evidence/adr-0009-phase1/)
COVER = 'route4_add 10.9.0.0/16 4100 10.0.2.2 1 1'
PROUTE = 'potroute4_%s %d 10.9.9.0/24 4100 10.0.2.2 1 ' + POT_RID + ' 101 %s 0 static 00000000'


def what():
    pot_out, plain_out, cpu = headend_frames()
    if len(pot_out) == 1 and not plain_out:
        return 'pot'
    if len(plain_out) == 1 and not pot_out:
        return 'plain'
    if not pot_out and not plain_out:
        return 'punt' if cpu else 'drop'
    return 'other'


def h_session():
    stop('fw', signal.SIGKILL)
    stop('sw', signal.SIGKILL)
    start_switch()
    c = start_forwarder()
    pot_session(c)
    c.send(COVER)
    time.sleep(1)
    return c


def h_refused(log0):
    """the ownership-refused lines the forwarder logged since log0"""
    return [ln for ln in open('/w/forwarder.log').read()[log0:].splitlines() if 'ownership-refused' in ln]


# H2 to H4: a delete of another kind on the key of a potroute (B3: Java sent myaddr4_del for a
# protected prefix after a reconnection, before ADR-0009)
for n, name, delete in ((2, 'myaddr4_del', 'myaddr4_del 10.9.9.0/24 -1 1'),
                        (3, 'droproute4_del', 'droproute4_del 10.9.9.0/24 1'),
                        (4, 'route4_del', 'route4_del 10.9.9.0/24 4100 10.0.2.2 1 1')):
    c = h_session()
    got = what()
    if n == 2:
        check('H1 potroute and covering route installed: frame leaves as PoT', got == 'pot', got)
    log0 = len(open('/w/forwarder.log').read())
    c.send(delete)
    time.sleep(1)
    got = what()
    check('H%d %s on the potroute key: refused, frame still leaves as PoT' % (n, name), got == 'pot', got)
    ref = h_refused(log0)
    check('H%d %s: ownership-refused logged once' % (n, name), len(ref) == 1, str(ref))
    check('H%d forwarder still connected' % n, procs['fw'].poll() is None and not c.closed)
    st = c.pot('potroute4', PROUTE % ('del', c.nextop(), '01'))
    got = what()
    check('H%d potroute4_del removes the potroute: the covering route applies' % n,
          st is not None and ' '.join(st[6:]) == 'ok' and got == 'plain', '%s; %s' % (st, got))
    c.close()
# H5 potroute4_del on the key of the controller's punt
c = h_session()
c.pot('potroute4', PROUTE % ('del', c.nextop(), '01'))
c.send('myaddr4_add 10.9.9.0/24 -1 1')
time.sleep(1)
got = what()
check('H5 punt (myaddr4) installed on the key: frame goes to the CPU port', got == 'punt', got)
log0 = len(open('/w/forwarder.log').read())
st = c.pot('potroute4', PROUTE % ('del', c.nextop(), '01'))
got = what()
check('H5 potroute4_del on the punted key: answered fail ownership-refused, the punt stays',
      st is not None and ' '.join(st[6:]) == 'fail ownership-refused' and got == 'punt', '%s; %s' % (st, got))
check('H5 ownership-refused logged once', len(h_refused(log0)) == 1, str(h_refused(log0)))
# H8 a malformed potroute4_del (unknown algorithm) on the same punt: its fail-closed path removes
# a punt only when it is the forwarder's own
log0 = len(open('/w/forwarder.log').read())
st = c.pot('potroute4', PROUTE % ('del', c.nextop(), '7f'))
got = what()
check('H8 malformed potroute4_del on the punted key: refused as malformed, the punt stays',
      st is not None and st[6] == 'fail' and st[7] != 'ownership-refused' and got == 'punt', '%s; %s' % (st, got))
check('H8 ownership-refused logged once', len(h_refused(log0)) == 1, str(h_refused(log0)))
c.send('myaddr4_del 10.9.9.0/24 -1 1')
time.sleep(1)
got = what()
check('H5 myaddr4_del removes the punt: the covering route applies', got == 'plain', got)
# H7 the forwarder's own punt for a refused potroute: potroute4_del removes it
st = c.pot('potroute4', PROUTE % ('add', c.nextop(), '7f'))
got = what()
check('H7 refused potroute (unknown algorithm): punted by the forwarder',
      st is not None and st[6] == 'fail' and got == 'punt', '%s; %s' % (st, got))
st = c.pot('potroute4', PROUTE % ('del', c.nextop(), '01'))
got = what()
check('H7 potroute4_del removes that punt: the covering route applies',
      st is not None and ' '.join(st[6:]) == 'ok' and got == 'plain', '%s; %s' % (st, got))
c.close()
# H6 control connection closed (the ctl-clear phase of B3): the potroute key becomes a drop
c = h_session()
got = what()
check('H6 potroute installed: frame leaves as PoT', got == 'pot', got)
log0 = len(open('/w/forwarder.log').read())
end_session(c)
time.sleep(1)
check('H6 control connection closed: every PoT entry removed',
      [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
got = what()
check('H6 control connection closed: frame dropped, never plain by the covering route', got == 'drop', got)
check('H6 forwarder logged the drop', 'replaced by a drop' in open('/w/forwarder.log').read()[log0:])
stop('fw', signal.SIGKILL)
stop('sw', signal.SIGKILL)
start_switch()

# ================================================================== F
section = 'F'
print('== F: CRC programming failure', flush=True)
# a thrift port where no switch listens: the CRC-32C programming cannot be confirmed
c = start_forwarder('--thrift_port 9999')
pot_caps = [t for t in c.caps if t == 'pot' or t.startswith('pot-')]
check('F1 programming failed: no PoT token announced', pot_caps == [], str(pot_caps))
base(c)
st = c.pot('potport', 'potport_add %d 1 01,02' % c.nextop())
check('F2 potport refused (not-ready)', st is not None and ' '.join(st[6:]) == 'fail not-ready', str(st))
st = c.pot('potroute4', 'potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000' % (c.nextop(), POT_RID))
check('F3 potroute refused (not-ready)', st is not None and ' '.join(st[6:]) == 'fail not-ready', str(st))
pot_out, plain_out, cpu = headend_frames()
check('F3 refused potroute: prefix punted, never forwarded', not pot_out and not plain_out and len(cpu) == 1)
check('F4 nothing installed', [entries(t) for t in ('tbl_pot_port', 'tbl_pot_prof', 'tbl_pot_prot')] == [0, 0, 0])
ok, d = transit_ok(c)
check('F5 PoT transit never forwarded', not ok, str(d))
c.close()
stop('fw')
stop('sw')

log = open('/w/forwarder.log').read()
# no part of the log may have a traceback, section H included: since ADR-0009 phase 3 the
# forwarder refuses those deletes instead of failing on them
if 'Traceback' in log:
    print(log[log.index('Traceback'):][:3000])
    results.append(('-', 'forwarder traceback', False))
by = {}
for s, _, ok in results:
    by.setdefault(s, [0, 0])
    by[s][0] += 1
    by[s][1] += 0 if ok else 1
print('SECTIONS: ' + ', '.join('%s %d/%d' % (s, n - f, n) for s, (n, f) in sorted(by.items())))
fails = sum(1 for _, _, ok in results if not ok)
print('RESULT: %d checks, %d failed' % (len(results), fails))
sys.exit(0 if fails == 0 else 1)
