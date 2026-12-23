#!/usr/bin/env python3
"""Run a test's commands (script.txt from tst2clab.py) against the Containerlab routers,
with the semantics of the freeRtr tester (src/org/freertr/user/userTester.java):

  rN tping <percent> <rounds> <args>   up to rounds+1 pings, one second apart, passes on the
                                       first result in range; a failure fails the test
  rN dping <inc> <exc> rM <args>       rM pings with size 1111 repeat 1111; the byte counters
                                       of rN's interfaces matching <inc> and not <exc> (show
                                       interface swsummary) must grow by less than 500000:
                                       the traffic must not cross rN's software path
  rN send <command>                    runs the command
  rN sync                              waits until rN has processed everything sent so far
  rN pcap <ifc> <file>                 packet capture <ifc> /cfg/<file name> (kept with the lab)
  rN output <command>                  keeps the command's output for the output block
  sleep <ms>
  output <file>                        writes the lines up to "!" to <lab>/<file name>,
                                       <!>show:N replaced by the Nth kept output
Other lines (pot-expect and the like, outside an output block) are ignored here.
Every exchange with a router is logged in <lab>/cli-<router>.log. The first "send clear
polka pot counters" writes "measured <unix time>" to <lab>/marks.txt, and the end of the script
"measured-end <unix time>": the measured phase that pote2e.py checks.

Usage: run_script.py <lab dir> [script file]   (default <lab dir>/script.txt)
env E2E_MAX_ROUNDS caps the rounds of every tping (comparison runs only).
Exits 1 when a tping or dping fails or a command cannot be run.
"""
import os, re, socket, subprocess, sys, time

lab = '.'
PREFIX = os.environ.get('CLAB_PREFIX', 'clab-polka-e2e-')


def mgmt_ip(node):
    return subprocess.run(['docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
                           PREFIX + node], capture_output=True, text=True, check=True).stdout.strip()


class Cli:
    seq = 0

    def __init__(self, node, ip):
        self.node = node
        self.s = socket.create_connection((ip, 2323), timeout=60)
        self.buf = b''
        self.log = open(os.path.join(lab, 'cli-%s.log' % node), 'a')
        self.cmd('terminal length 0')
        self.cmd('terminal tablemode fancy')

    def _read(self, until, timeout):
        end = time.time() + timeout
        self.s.settimeout(1)
        while time.time() < end:
            m = re.search(until, self.buf)
            if m:
                out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                txt = out.decode(errors='replace')
                self.log.write(txt)
                self.log.flush()
                return txt
            try:
                d = self.s.recv(4096)
            except socket.timeout:
                continue
            if not d:
                # the router closed the session (freeRtr ends an idle one): a new session
                raise OSError('session closed by ' + self.node)
            self.buf += re.sub(rb'\xff[\xfb-\xfe].|\xff[^\xfb-\xfe]', b'', d)   # drop telnet negotiation
        return None

    def cmd(self, line, timeout=120):
        """run one exec command; returns its output lines (None when the router did not answer).
        A comment line sent after it marks the end: the router reads it only once the command
        has finished, as the tester's !begin/!end-command lines do."""
        Cli.seq += 1
        mark = '!e2e-end-%d' % Cli.seq
        self.buf = b''
        self.s.sendall(('%s\r\n%s\r\n' % (line, mark)).encode())
        out = self._read(re.escape(mark.encode()) + rb'[^\n]*\n', timeout)
        if out is None:
            return None
        lines = out.replace('\r', '').split('\n')
        # drop the echo of the command and everything after the marker
        res, started = [], False
        for ln in lines:
            if mark in ln:
                break
            if not started:
                if ln.rstrip().endswith(line):
                    started = True
                continue
            res.append(ln.rstrip())
        return [ln for ln in res if ln.strip()]

    def ping(self, args):
        self.buf = b''
        self.s.sendall(('ping %s\r\n' % args).encode())
        out = self._read(rb'result=[0-9.]+%', 600)
        if out is None:
            return -1
        return int(float(re.search(r'result=([0-9.]+)%', out).group(1)))


clis = {}


def connect(node):
    for _ in range(60):
        try:
            return Cli(node, mgmt_ip(node))
        except OSError:
            time.sleep(2)
    raise SystemExit('cannot reach the CLI of ' + node)


def cli(node):
    if node not in clis:
        clis[node] = connect(node)
    return clis[node]


def retry(node, fn):
    """run fn(cli) once more on a new session if the telnet session was closed"""
    for attempt in (1, 2):
        try:
            return fn(cli(node))
        except OSError:
            clis[node] = connect(node)
    return None


def ping(node, args):
    r = retry(node, lambda c: c.ping(args))
    if r is None or r < 0:
        # the ping did not finish: the session is still busy with it, start a new one
        try:
            clis.pop(node).s.close()
        except (KeyError, OSError):
            pass
        return -1
    return r


def tping(node, want, rounds, args):
    lo, _, hi = want.partition('-')
    lo, hi = int(lo), int(hi or lo)
    got = -1
    rounds = int(rounds)
    if os.environ.get('E2E_MAX_ROUNDS'):
        # comparison runs (with and without a change) where many pings are expected to fail:
        # the same cap on both sides keeps the outcomes comparable and the run short
        rounds = min(rounds, int(os.environ['E2E_MAX_ROUNDS']))
    for _ in range(rounds + 1):
        got = ping(node, args)
        if lo <= got <= hi:
            break
        time.sleep(1)
    return lo <= got <= hi, got


def swsummary(node, inc, exc):
    """sum of the counters of the interfaces matching inc and not exc, as userTesterPrc.getSummary"""
    def run(c):
        c.cmd('terminal tablemode raw')
        out = c.cmd('show interface swsummary')
        c.cmd('terminal tablemode fancy')
        return out
    out = retry(node, run) or []
    tot, used = 0, 0
    for ln in out:
        if inc not in ln or exc in ln:
            continue
        cells = [x for x in ln.split(';') if x != '']
        if len(cells) < 3:
            continue
        tot += sum(int(x) if x.isdigit() else 0 for x in cells)
        used += 1
    return tot if used else -1


def dping(node, inc, exc, other, args):
    """returns (ok, detail) with the tester's rules"""
    add = ' size 1111 repeat 1111'
    if os.environ.get('E2E_MAX_ROUNDS'):
        add += ' timeout 100'   # comparison runs: a path that is down fails in 2 minutes, not 18
    old = swsummary(node, inc, exc)
    for rnd in range(6):
        got = ping(other, args + add)
        if got < 90:
            return False, 'ping %d%%' % got
        cur = swsummary(node, inc, exc)
        if cur < 1000:
            return False, 'no counters (%d)' % cur
        tot = cur - old
        old = cur
        if tot < 500000:
            return True, 'software path grew %d bytes' % tot
    return False, 'too much traffic %d' % tot


def mark(what):
    with open(os.path.join(lab, 'marks.txt'), 'a') as f:
        f.write('%s %.6f\n' % (what, time.time()))


def main(argv):
    global lab
    lab = argv[0]
    script = argv[1] if len(argv) > 1 else os.path.join(lab, 'script.txt')
    lines = [ln.rstrip('\n') for ln in open(script)]
    shows, fails, total, i, measured = [], [], 0, 0, False
    while i < len(lines):
        ln = lines[i].strip()
        i += 1
        if not ln or ln.startswith('!'):
            continue
        w = ln.split()
        if w[0] == 'sleep':
            time.sleep(max(1, int(w[1])) / 1000.0)
            continue
        if w[0] == 'output':
            out = []
            while i < len(lines) and lines[i].strip() != '!':
                o = lines[i].rstrip()
                i += 1
                if o.startswith('<!>show:'):
                    out.extend(shows[int(o[len('<!>show:'):])])
                else:
                    out.append(o)
            i += 1
            open(os.path.join(lab, os.path.basename(w[1])), 'w').write('\n'.join(out) + '\n')
            print('wrote %s' % os.path.basename(w[1]), flush=True)
            continue
        if not re.match(r'^r\d+$', w[0]) or len(w) < 2:
            continue
        node, verb, rest = w[0], w[1], ' '.join(w[2:])
        if verb == 'tping':
            want, rounds, args = rest.split(' ', 2)
            ok, got = tping(node, want, rounds, args)
            total += 1
            if not ok:
                fails.append(ln)
            print('%-4s ping %-34s expected %-7s got %4d%%  %s' % (node, args, want + '%', got, 'PASS' if ok else 'FAIL'), flush=True)
        elif verb == 'dping':
            inc, exc, other, args = rest.split(' ', 3)
            ok, why = dping(node, inc, exc, other, args)
            total += 1
            if not ok:
                fails.append(ln)
            print('%-4s dping %-33s via %s: %s  %s' % (other, args, node, why, 'PASS' if ok else 'FAIL'), flush=True)
        elif verb in ('send', 'sync', 'pcap', 'output'):
            if verb == 'send':
                c = rest
                if rest.startswith('clear polka pot counters') and not measured:
                    mark('measured')
                    measured = True
            elif verb == 'sync':
                c = ''
            elif verb == 'pcap':
                ifc, f = rest.split(' ', 1)
                c = 'packet capture %s /cfg/%s' % (ifc, os.path.basename(f))
            else:
                c = rest
            out = retry(node, lambda x: x.cmd(c))
            if out is None:
                fails.append(ln)
                print('%-4s %s: no answer  FAIL' % (node, ln), flush=True)
                out = []
            if verb == 'output':
                shows.append(['%s#%s' % (node, c)] + out)
            print('%-4s %s %s' % (node, verb, rest), flush=True)
    mark('measured-end')
    print('RESULT: %d tpings and dpings, %d failed' % (total, len(fails)))
    for f in fails:
        print('FAILED: ' + f)
    return 0 if not fails else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
