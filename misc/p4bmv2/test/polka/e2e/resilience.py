#!/usr/bin/env python3
"""Controller loss, controller disconnection and switch restart on the BMv2 node of a running
end-to-end lab (issue #61, B3). Run after run_script.py, in the same lab, with forwarder.py
started with --pot.

usage: resilience.py [--nopot] <plan> <lab dir>
  plan: polkapot01 or polkapot02 (suffixes -t6 for polkapot02, -rb), forwarder.py with --pot;
        rout180, the same phases for plain PolKA only (with or without --pot)

Probes (pings over telnet, as run_script.py):
  protected  through the BMv2 proof of transit paths: headend potroute (r4 to 2.2.2.203 and
             4321::203), and for polkapot02 transit (r3 to 2.2.2.214) and egress (r4 to
             2.2.2.201)
  legacy     plain PolKA through BMv2 both ways: r6 to 2.2.2.205 over the domain of r1, and
             in rout180 r4 to 2.2.2.203 (tunnel to r1, then r1's tunnel to r3). In
             polkapot02 the replies of r5 return over its proof of transit tunnel to r1, so
             there is no plain PolKA round trip: r6 to 2.2.2.205 is reported, not asserted
Phases, each held by /dp/hold so that dp-entry.sh starts nothing again until it is removed:
  agent-kill    forwarder.py killed with SIGKILL: no cleanup runs, its PoT entries stay in
                BMv2; the lease (3 s) must expire and close every protected path
  ctl-clear     the controller closes the connection (r1: clear p4lang p4): forwarder.py
                expires the lease, removes its PoT entries and exits
  switch-kill   simple_switch_grpc killed with SIGKILL: forwarder.py must notice (lease write
                fails) and exit; dp-entry.sh starts an empty switch, the new forwarder.py
                programs it from scratch
  partition     (issue #66) the management link of BMv2 silently drops every packet both
                ways (tc matchall drop on eth1): no connection is closed, the controller
                just goes quiet. forwarder.py, with its default idle timeout (100 s) and the
                controller's own keepalive cadence (every 31 export rounds), must remove its
                PoT state and exit on its own within the timeout and a few seconds; the window
                starts there. The partition is lifted with the hold
In each phase:
  1. the window is entered and, once the lease has run out, held for 15 s while the
     protected probes run: each must get 0% (dropped);
  2. the legacy probes run too: for agent-kill and ctl-clear they must get 100% (plain PolKA
     does not depend on the lease, and the entries of a forwarder that is gone stay); for
     switch-kill there is no switch, nothing is asserted;
  3. the PoT tables and the lease register are read in the window (simple_switch_CLI);
  4. the hold is removed; recovered means every protected and legacy probe at 100% without
     a loss for 30 s (at most 240 s): after a reconnection the controller brings the exported
     ports up again and its routes converge again (it withdraws and re-adds the tunnel
     routes, and with them the potroutes), which takes longer on a slower host. The time of
     the first full pass and the start of the 30 s are recorded; then every probe is asserted
     with 10 pings;
  5. with proof of transit, r1 must again show every potport, potprof and potroute
     installed, and no failure.
--nopot (forwarder.py without --pot, as before B2; plan rout180 only): agent-kill as above;
  ctl-clear is observed for 5 s only (the forwarder of before B2 does not leave on a closed
  control connection: it loops, printing an empty line; its CPU time and log growth are
  recorded) and that forwarder is then killed so the next one connects; switch-kill is
  skipped (that forwarder never notices a switch restart). Nothing is asserted for these two.
The windows go to <lab>/marks.txt as "outage <phase> <start> <end>" for pote2e.py, which
checks in the BMv2 captures that no packet to a protected destination left BMv2 in a window.
At the end, r3's counters (polkapot02: and r4's) must show no missing and no fail for the
whole resilience run: no protected packet reached a verifier without its proof (polkapot04:
no fail, missing reported; see PROBES).
Every observation goes to stdout; exit 1 if any assertion fails.
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_script as rs  # noqa: E402

R6R5 = ('r6', '2.2.2.205 vrf v1 sou lo1')
PROBES = {
    'polkapot01': dict(protected=[('r4', '2.2.2.203 vrf v1 sou lo1'), ('r4', '4321::203 vrf v1 sou lo1')],
                       legacy=[R6R5], info=[], verifiers=['r3']),
    'polkapot02': dict(protected=[('r4', '2.2.2.203 vrf v1 sou lo1'), ('r4', '4321::203 vrf v1 sou lo1'),
                                  ('r3', '2.2.2.214 vrf v1 sou lo1'), ('r4', '2.2.2.201 vrf v1 sou lo1')],
                       legacy=[], info=[R6R5], verifiers=['r3', 'r4']),
    # ADR-0009 tests 3 and 4 on BMv2: the phases of polkapot01 with the covering routes of polkapot04
    # in place (it has no r5 and r6, so no legacy probe). r3's missing is reported, not asserted:
    # while a controller is away, r1's sdn ports are down and the legacy tunnels to r4 resolve
    # through the covering route for a moment, so a few of r3's replies to r4's lo1 come back to
    # r3 in plain PolKA on the route id its profiles protect (1 or 2 after each reconnection, CI
    # run 51621775384); r3 counts them missing and drops them. They are not protected traffic:
    # pote2e.py asserts from the captures that no packet to a protected destination left BMv2
    # without its proof, at any time
    'polkapot04': dict(protected=[('r4', '2.2.2.203 vrf v1 sou lo1'), ('r4', '4321::203 vrf v1 sou lo1')],
                       legacy=[], info=[], verifiers=['r3'], missing_info=True),
    'rout180': dict(protected=[], legacy=[R6R5, ('r4', '2.2.2.203 vrf v1 sou lo1')], info=[], verifiers=[]),
}
DP = rs.PREFIX + 'dp'
HOLD_S = 15
STABLE_S = 30
LEASE_S = 3
POT_IDLE_S = 100        # forwarder.py's default --pot-idle


def dp(*cmd, check=False):
    r = subprocess.run(['docker', 'exec', DP] + list(cmd), capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit('dp: %s: %s' % (' '.join(cmd), r.stderr))
    return r.stdout


def swcli(*lines):
    return subprocess.run(['docker', 'exec', '-i', DP, 'simple_switch_CLI', '--thrift-port', '9090'],
                          input='\n'.join(lines) + '\n', capture_output=True, text=True).stdout


def dp_state():
    out = swcli('register_read ig_ctl.ig_ctl_pot_lease.pot_lease 0',
                'table_num_entries ig_ctl.ig_ctl_polka.tbl_pot_port',
                'table_num_entries ig_ctl.ig_ctl_polka.tbl_pot_prof',
                'table_num_entries ig_ctl.ig_ctl_polka.tbl_pot_prot',
                'table_num_entries ig_ctl.ig_ctl_polka.tbl_polka')
    keep = [ln.strip() for ln in out.splitlines() if 'pot_lease' in ln or 'entries' in ln.lower() or 'Error' in ln
            or 'Could not' in ln or ln.strip().isdigit()]
    return ' | '.join(keep) if keep else '(switch not answering)'


def once(node, args, repeat=5):
    return rs.ping(node, '%s repeat %d timeout 500' % (args, repeat))


fails = []


def check(cond, what):
    print('  %s  %s' % ('PASS' if cond else 'FAIL', what), flush=True)
    if not cond:
        fails.append(what)


def partition(on):
    """drop every packet on the management link, both ways, without closing anything"""
    if on:
        for cmd in (['qdisc', 'add', 'dev', 'eth1', 'ingress'],
                    ['filter', 'add', 'dev', 'eth1', 'parent', 'ffff:', 'matchall', 'action', 'drop'],
                    ['qdisc', 'add', 'dev', 'eth1', 'root', 'handle', '1:', 'prio'],
                    ['filter', 'add', 'dev', 'eth1', 'parent', '1:', 'matchall', 'action', 'drop']):
            dp('tc', *cmd, check=True)
    else:
        dp('tc', 'qdisc', 'del', 'dev', 'eth1', 'ingress')
        dp('tc', 'qdisc', 'del', 'dev', 'eth1', 'root')


ACTIVE_AFTER_S = 10     # partition: the protected probes before the timeout start this late


def wait_idle_exit(plan):
    """partition: before the timeout PoT is still active (the documented exposure: the
    dataplane keeps the last state of the controller), so the protected probes still pass
    and every packet to a protected destination must leave with its proof; that window
    goes to marks.txt as "active", for pote2e.py. Then the forwarder must leave on its own,
    by its idle timeout"""
    t = time.time()
    before = dp('cat', '/dp/events.log').count('forwarder exited')
    if plan['protected']:
        time.sleep(ACTIVE_AFTER_S)
        a0 = time.time()
        for node, args in plan['protected']:
            got = once(node, args)
            check(got == 100, '%s ping %s before the timeout: %d%% (expected 100%%: PoT still active, every '
                  'packet with its proof)' % (node, args, got))
        a1 = time.time()
        with open(os.path.join(rs.lab, 'marks.txt'), 'a') as f:
            f.write('active partition %.6f %.6f\n' % (a0, a1))
        check(dp('cat', '/dp/events.log').count('forwarder exited') == before,
              'forwarder still connected %.0f s into the partition (before its timeout)' % (a1 - t))
    while time.time() < t + POT_IDLE_S + 40:
        if dp('cat', '/dp/events.log').count('forwarder exited') > before:
            break
        time.sleep(0.5)
    took = time.time() - t
    exited = dp('cat', '/dp/events.log').count('forwarder exited') > before
    check(exited and took <= POT_IDLE_S + 5, 'forwarder left by itself %.1f s into the partition (idle timeout %d s)'
          % (took, POT_IDLE_S))
    log = dp('tail', '-c', '20000', '/dp/forwarder.log')
    check('no line from the control plane for' in log and 'control connection lost, removing proof of transit state' in log,
          'forwarder logged the idle timeout and removed its PoT state')
    probe = dp('ss', '-tn', 'dst', '10.10.10.227')
    print('  control connection seen from BMv2 after the exit: %s' % ' '.join(probe.split()[5:]) or '-', flush=True)


def phase(name, plan, enter, wait=None, leave=None):
    print('== phase %s' % name, flush=True)
    dp('touch', '/dp/hold', check=True)
    t_enter = time.time()
    enter()
    if wait:
        wait()
    time.sleep(LEASE_S + 2)
    t0 = time.time()
    print('  dataplane state in the window: %s' % dp_state(), flush=True)
    for node, args in plan['protected']:
        got = once(node, args)
        check(got == 0, '%s ping %s in the window: %d%% (expected 0%%: dropped)' % (node, args, got))
    for node, args in plan['legacy'] + plan['info']:
        got = once(node, args)
        if name == 'switch-kill' or (node, args) in plan['info']:
            print('  info  %s ping %s in the window: %d%%' % (node, args, got), flush=True)
        else:
            check(got == 100, '%s ping %s (plain PolKA) in the window: %d%% (expected 100%%)' % (node, args, got))
    while time.time() < t0 + HOLD_S:
        time.sleep(0.5)
    t1 = time.time()
    with open(os.path.join(rs.lab, 'marks.txt'), 'a') as f:
        f.write('outage %s %.6f %.6f\n' % (name, t0, t1))
    if leave:
        leave()
    dp('rm', '-f', '/dp/hold', check=True)
    t_rel = time.time()
    probes = list(plan['protected']) + list(plan['legacy'])
    first, since, stable = None, None, False
    while not stable and time.time() < t_rel + 240:
        if all(once(node, args, repeat=3) == 100 for node, args in probes):
            now = time.time()
            first = first if first is not None else now - t_rel
            since = since if since is not None else now
            stable = now - since >= STABLE_S
        else:
            since = None
            time.sleep(1)
    check(stable, 'every probe at 100%%: first full pass %s s, then without a loss for %d s from %s s after the hold '
          'was removed (window entered %.1f s before)'
          % ('%.1f' % first if first is not None else '-', STABLE_S,
             '%.1f' % (since - t_rel) if since is not None else '-', t_rel - t_enter))
    for node, args in plan['protected'] + plan['legacy']:
        got = once(node, args, repeat=10)
        check(got == 100, '%s ping %s after recovery: %d%%' % (node, args, got))
    for node, args in plan['info']:
        print('  info  %s ping %s after recovery: %d%%' % (node, args, once(node, args, repeat=10)), flush=True)
    if plan['protected']:
        inst = rs.retry('r1', lambda c: c.cmd('show polka pot install')) or []
        rows = [ln for ln in inst if ln.strip().startswith('|') and ('potroute' in ln or 'potprof' in ln or 'potport' in ln)
                and 'entry' not in ln]
        bad = [ln for ln in rows if 'installed' not in ln]
        check(rows and not bad, 'r1: %d potport/potprof/potroute entries, all installed%s'
              % (len(rows), '' if not bad else ': ' + '; '.join(' '.join(b.split()) for b in bad)))
    print('  dataplane state after recovery: %s' % dp_state(), flush=True)


def observe_clear_nopot():
    """ctl-clear with the forwarder of before B2: observed, not asserted"""
    print('== phase ctl-clear (observed: forwarder without --pot)', flush=True)
    size = lambda: int(dp('sh', '-c', 'stat -c %s /dp/forwarder.log').strip() or 0)
    cpu = lambda: dp('sh', '-c', "ps -o time=,pcpu= -C python -C python3 | head -3").strip().replace('\n', ' / ')
    dp('touch', '/dp/hold', check=True)
    s0 = size()
    rs.retry('r1', lambda c: c.cmd('clear p4lang p4'))
    time.sleep(5)
    s1 = size()
    print('  info  5 s after the controller closed the connection: forwarder still running %s, log grew %d bytes'
          % (cpu() or '(no process)', s1 - s0), flush=True)
    print('  info  ' + ' '.join(dp('sh', '-c', 'tail -c 300 /dp/forwarder.log').split())[-120:], flush=True)
    got = once(*R6R5)
    print('  info  %s ping %s with that forwarder: %d%%' % (R6R5[0], R6R5[1], got), flush=True)
    dp('pkill', '-KILL', '-f', 'forwarder.py')
    dp('rm', '-f', '/dp/hold', check=True)
    t = time.time()
    full = False
    while not full and time.time() < t + 120:
        full = all(once(n, a, repeat=3) == 100 for n, a in [R6R5, ('r4', '2.2.2.203 vrf v1 sou lo1')])
    print('  info  plain PolKA probes at 100%% again %.1f s after that forwarder was killed: %s'
          % (time.time() - t, full), flush=True)


def main(argv):
    nopot = argv[:1] == ['--nopot']
    if nopot:
        argv = argv[1:]
    plan_name, rs.lab = argv
    plan = dict(PROBES[plan_name.replace('-rb', '').replace('-crc32c', '').replace('p4lang-', '').replace('-t6', '')])
    if '-t6' in plan_name:
        plan['protected'] = plan['protected'] + [('r3', '4321::214 vrf v1 sou lo1')]
    print('== before', flush=True)
    for node, args in plan['protected'] + plan['legacy'] + plan['info']:
        ok, got = rs.tping(node, '100', 10, args)
        check(ok, '%s ping %s before: %d%%' % (node, args, got))
    for v in plan['verifiers']:
        rs.retry(v, lambda c: c.cmd('clear polka pot counters'))
    print('  dataplane state: %s' % dp_state(), flush=True)

    phase('agent-kill', plan, lambda: dp('pkill', '-KILL', '-f', 'forwarder.py'))
    if nopot:
        observe_clear_nopot()
        print('== phase switch-kill skipped (forwarder without --pot)', flush=True)
    else:
        phase('ctl-clear', plan, lambda: rs.retry('r1', lambda c: c.cmd('clear p4lang p4')))
        phase('switch-kill', plan, lambda: dp('pkill', '-KILL', '-f', 'simple_switch_grpc'))
        phase('partition', plan, lambda: partition(True), wait=lambda: wait_idle_exit(plan), leave=lambda: partition(False))

    print('== verifiers over the whole resilience run', flush=True)
    for v in plan['verifiers']:
        out = rs.retry(v, lambda c: c.cmd('show polka pot counters')) or []
        print('\n'.join('  ' + ln for ln in out), flush=True)
        hdr, okrows = None, 0
        for ln in out:
            cells = [c.strip() for c in ln.strip().strip('|').split('|')]
            if cells and cells[0] == 'profile':
                hdr = cells
                continue
            if hdr and len(cells) == len(hdr) and cells[0] and not set(cells[0]) <= set('~-_'):
                row = dict(zip(hdr, cells))
                if 'missing' in row:
                    okrows += 1
                    if plan.get('missing_info'):
                        check(row['fail'] == '0',
                              '%s profile %s: fail %s (expected 0), missing %s (reported, see PROBES)' % (v, row['profile'], row['fail'], row['missing']))
                    else:
                        check(row['missing'] == '0' and row['fail'] == '0',
                              '%s profile %s: fail %s, missing %s (expected 0 and 0)' % (v, row['profile'], row['fail'], row['missing']))
        check(okrows > 0, '%s: profile counters read' % v)
    ev = dp('cat', '/dp/events.log')
    print('== dp events\n' + ev, flush=True)
    print('RESULT: %d failed' % len(fails))
    for f in fails:
        print('FAILED: ' + f)
    return 0 if not fails else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
