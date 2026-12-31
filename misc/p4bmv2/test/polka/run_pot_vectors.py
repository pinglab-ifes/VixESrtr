#!/usr/bin/env python3
"""Run CRC4EVER vectors through BMv2 crc32_custom (issue #61, stage B1).

Usage: run_pot_vectors.py <pot_vectors_crc4ever.txt> <pot_hash.json> <image>

Two independent sources of expected values:
  golden  every transit hop and every 0x02 headend seed of the golden vector file, which the
          Java reference generates (misc/forward/pot_vectors_crc4ever.txt, issue #13)
  potref  random and edge-case inputs whose expected values come from misc/pot/potref.py, a
          separate Python implementation of CRC-32C (no shared code with the Java reference)
Every golden expectation is also recomputed with potref; a disagreement there is a failure.

Controls, each in its own switch run, must make the vectors differ:
  unprogrammed   the calculations keep the BMv2 default parameters
  ieee           CRC-32 IEEE, initial value 0, no reflection, the hash of the original
                 CRC4EVER prototype (nerds-ufes/CRC4EVER), which is not wire-compatible
  no-init        CRC-32C without the initial value and final XOR
  no-reflect     CRC-32C without reflection
  hop-only       only the hop calculation programmed: the seed vectors must differ

Exit code 0 only if every vector matches and every control differs.
"""
import json, os, random, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', 'pot'))
import potref  # noqa: E402
from scapy.all import Ether, Raw, rdpcap, wrpcap  # noqa: E402

vec_file, json_file, image = sys.argv[1:4]

CRC32C = (0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, True, True)
CONTROLS = {
    'unprogrammed': None,
    'ieee': (0x04C11DB7, 0, 0, False, False),
    'no-init': (0x1EDC6F41, 0, 0, True, True),
    'no-reflect': (0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, False, False),
}
RESULT_OFF = 14 + 1 + 4 + 2 + 4 + 4 + 16

# ---- the two calculations of the probe, told apart by their inputs

prog = json.load(open(json_file))
calcs = {}
for c in prog.get('calculations', []):
    if c.get('algo') != 'crc32_custom':
        continue
    # p4c copies the fields into temporaries, so the names are lost: the hop hashes three
    # values (nodeID, out, proof), the seed two (profile, routeID)
    n = len(c['input'])
    if n == 3:
        calcs['hop'] = c['name']
    elif n == 2:
        calcs['seed'] = c['name']
if sorted(calcs) != ['hop', 'seed'] or len([c for c in prog['calculations'] if c.get('algo') == 'crc32_custom']) != 2:
    raise SystemExit('expected exactly two crc32_custom calculations (hop, seed) in %s, got %r' % (json_file, calcs))

# ---- vectors: (kind, label, nodeid, out, proof, profile, routeid, expected)

def frame_fields(hexframe):
    """88b5 frame from the ethertype on: returns routeid, profile, proof"""
    d = bytes.fromhex(hexframe)[2:]
    return d[4:20], int.from_bytes(d[24:28], 'big'), int.from_bytes(d[28:32], 'big')

vectors = []
polys = {}
ref_disagree = []
for line in open(vec_file):
    w = line.split()
    if not w or w[0].startswith('#'):
        continue
    if w[0] == 'poly':
        polys[int(w[1])] = int(w[2], 16)
        continue
    if w[0] != 'vector':
        continue
    f = dict(x.split('=', 1) for x in w[2:] if '=' in x)
    if (f.get('role') == 'receive' and f.get('reason') == 'transit' and f.get('alg') in ('01', '02')
            and f['in'].startswith('88b5')):
        node = int(f['node'])
        nxt = int(f['next'])
        _, _, pin = frame_fields(f['in'])
        _, _, pout = frame_fields(f['out'])
        if potref.hop(pin, polys[node], nxt) != pout:
            ref_disagree.append(w[1])
        vectors.append(('hop', 'golden ' + w[1], polys[node], nxt, pin, 0, bytes(16), pout))
    elif f.get('role') == 'headend' and f.get('alg') == '02':
        rid = bytes.fromhex(f['routeid'])
        pid = int(f['pid'])
        init = int(f['init'], 16)
        if potref.seed(0x02, pid, rid) != init:
            ref_disagree.append(w[1])
        vectors.append(('seed', 'golden ' + w[1], 0, 0, 0, pid, rid, init))

rnd = random.Random(20261222)
edge32 = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
edge16 = [0, 1, 0x7FFF, 0x8000, 0xFFFF]
for i in range(60):
    nid = edge32[i] if i < 5 else rnd.getrandbits(32)
    out = edge16[i] if i < 5 else rnd.getrandbits(16)
    prf = edge32[4 - i] if i < 5 else rnd.getrandbits(32)
    vectors.append(('hop', 'potref hop %d' % i, nid, out, prf, 0, bytes(16), potref.hop(prf, nid, out)))
for i in range(40):
    pid = edge32[i] if i < 5 else rnd.getrandbits(32)
    rid = (bytes(16) if i == 0 else b'\xff' * 16 if i == 1 else rnd.getrandbits(128).to_bytes(16, 'big'))
    vectors.append(('seed', 'potref seed %d' % i, 0, 0, 0, pid, rid, potref.crc32c(pid.to_bytes(4, 'big') + rid)))

# ---- one switch run

def packet(v):
    kind, _, nid, out, prf, pid, rid, _ = v
    body = (bytes([1 if kind == 'hop' else 2]) + nid.to_bytes(4, 'big') + out.to_bytes(2, 'big') +
            prf.to_bytes(4, 'big') + pid.to_bytes(4, 'big') + rid + bytes(4))
    return Ether(dst='00:00:00:00:00:02', src='00:00:00:00:00:01', type=0x88b6) / Raw(body)

def cli(name, cmd):
    r = subprocess.run(['docker', 'exec', '-u', '0', '-i', name, 'simple_switch_CLI', '--thrift-port', '9090'],
                       input=cmd + '\n', capture_output=True, text=True)
    out = r.stdout + r.stderr
    # simple_switch_CLI exits 0 when it rejects a command: look at its output as well
    ok = r.returncode == 0 and not any(w in out for w in ('Error', 'Traceback', 'Could not connect', 'Invalid'))
    return ok, out

def program(name, calc, p):
    poly, init, xor, rin, rout = p
    cmd = 'set_crc32_parameters %s 0x%08x 0x%08x 0x%08x %s %s' % (
        calc, poly, init, xor, 'true' if rin else 'false', 'true' if rout else 'false')
    for _ in range(50):
        ok, out = cli(name, cmd)
        if ok:
            return
        time.sleep(0.2)
    raise SystemExit('could not program %s: %s' % (calc, out))

def run(params, vs):
    """params: dict calc kind -> parameters (missing = left unprogrammed); returns results"""
    work = tempfile.mkdtemp(prefix='pot-vec-', dir=os.getcwd())
    shutil.copy(json_file, os.path.join(work, 'prog.json'))
    wrpcap(os.path.join(work, 'p0_in.pcap'), [packet(v) for v in vs])
    name = 'pot-vec'
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    # --use-files 10: the switch waits 10 s before it reads p0_in.pcap, the window in which
    # the parameters are set (as run_vectors.py does for crc16_custom)
    subprocess.run(['docker', 'run', '-d', '--name', name, '-u', '%d:%d' % (os.getuid(), os.getgid()),
                    '-v', work + ':/w', '-w', '/w', image,
                    'simple_switch', '--use-files', '10', '-i', '0@p0', '--thrift-port', '9090', 'prog.json'],
                   check=True, capture_output=True)
    try:
        t0 = time.time()
        for kind, p in params.items():
            program(name, calcs[kind], p)
        if time.time() - t0 > 8:
            raise SystemExit('programming took %.1f s, too close to the 10 s window' % (time.time() - t0))
        out_pcap = os.path.join(work, 'p0_out.pcap')
        pkts = []
        deadline = time.time() + 60
        while time.time() < deadline:
            time.sleep(1)
            try:
                pkts = rdpcap(out_pcap)
            except Exception:
                continue
            if len(pkts) >= len(vs):
                break
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    return [int.from_bytes(bytes(p)[RESULT_OFF:RESULT_OFF + 4], 'big') for p in pkts]

# ---- main run and controls

fail = 0
for label in ref_disagree:
    print('REFERENCE DISAGREES (Java golden vs potref): %s' % label)
    fail += 1

got = run({'hop': CRC32C, 'seed': CRC32C}, vectors)
print('BMv2 crc32_custom, CRC-32C (poly 0x1EDC6F41, init/xorout 0xFFFFFFFF, reflected)')
if len(got) != len(vectors):
    print('output packets: %d of %d  FAIL' % (len(got), len(vectors)))
    fail += len(vectors)
else:
    for src in ('golden', 'potref'):
        for kind in ('hop', 'seed'):
            sel = [(v, g) for v, g in zip(vectors, got) if v[0] == kind and v[1].startswith(src)]
            bad = [(v, g) for v, g in sel if v[7] != g]
            print('  %-6s %-4s %4d vectors, %4d match' % (src, kind, len(sel), len(sel) - len(bad)))
            for v, g in bad:
                print('    MISMATCH %s expected=%08x bmv2=%08x' % (v[1], v[7], g))
            fail += len(bad)

controls_ok = True
for cname, p in list(CONTROLS.items()) + [('hop-only', 'hop-only')]:
    if p == 'hop-only':
        params, vs = {'hop': CRC32C}, [v for v in vectors if v[0] == 'seed']
    elif p is None:
        params, vs = {}, vectors
    else:
        params, vs = {'hop': p, 'seed': p}, vectors
    g = run(params, vs)
    differ = sum(1 for v, x in zip(vs, g) if v[7] != x)
    good = len(g) == len(vs) and differ == len(vs)
    controls_ok &= good
    print('control %-12s %d/%d vectors differ, %d packets out  %s' % (cname, differ, len(vs), len(g), 'ok' if good else 'FAIL'))

print('RESULT: %d vectors, %d mismatches, controls %s' % (len(vectors), fail, 'ok' if controls_ok else 'FAIL'))
sys.exit(0 if fail == 0 and controls_ok else 1)
