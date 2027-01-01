#!/usr/bin/env python3
"""Generate the p4lang-polkahet*.tst heterogeneous interoperability tests (TC-HET, issue #51).

usage: python3 misc/pot/genhet.py cfg

One chain of six polka nodes, every one a different implementation:

    r1 --- [r3] --- [r5] --- [r7] --- [r9] --- r10
    java   pcap     dpdk     xsk      xdp      java
           (r2)     (r4)     (r6)     (r8)

r1 and r10 are java routers; r3, r5, r7 and r9 are dataplanes, pinned to their backend
with 'feature', each controlled by the java router in brackets below it. polka node ids:
r1 1, r2 2, r4 3, r6 4, r8 5, r10 6 (a controller and its dataplane are one polka node).

polkahet20 to 25 put BMv2 at node 4 (#61); polkahet26 to 31 put Tofino at node 4 and BMv2 at
node 5 (#17, the Tofino 2 profile), and need no root.

run with every profile at once, as root (p4xsk and p4xdp load xdp programs):
  sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -jar rtr.jar test tester p4lang-polkahet
      other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-xsk.ini other p4lang-xdp.ini retry 3
a run without one of the images reports the tests as not applicable.

roles (H headend, T transit, E egress); every implementation takes every role:
  polkahet01: H java r1, T pcap dpdk xsk xdp, E java r10
  polkahet02: H pcap, T dpdk xsk, E xdp
  polkahet03: H xdp, T xsk dpdk (reverse direction), E pcap
  polkahet04: H dpdk, T xsk xdp, E java r10
  polkahet05: H xsk, T dpdk pcap, E java r1
  polkahet06: H java r1, T pcap, E dpdk
  polkahet07: H java r10, T xdp, E xsk
ADR-0008, segment routing labels steered at a dataplane headend (phase 1 asserted the bypass),
with label stacks and the headend's adjacency sid injected:
  polkahet12: H pcap, polkahet13: H dpdk, polkahet14: H xsk, polkahet15: H xdp
ADR-0009 phase 4, a covering route by plain ip from a dataplane headend, its pot tunnels down
and up, then its dataplane restarted (P4VETH_RESTART); no measured frame may cross plain:
  polkahet32: H pcap, polkahet33: H dpdk, polkahet34: H xsk, polkahet35: H xdp,
  polkahet36: H bmv2, polkahet37: H tofino (longer than 5 minutes: the routers move their reload, #83)
ADR-0008, the same across a reconnection of the headend's dataplane (P4VETH_RESTART), then the
pot profiles removed and the labels back to their swap:
  polkahet16: H pcap, polkahet17: H dpdk, polkahet18: H xsk, polkahet19: H xdp
negatives, one dataplane egress each, route A in enforce and route B in monitor:
  polkahet08: E pcap, polkahet09: E dpdk, polkahet10: E xsk, polkahet11: E xdp
  scenarios: correct proof, stripped pot header (plain polka on a protected route), path
  deviation (the profile authorises another path: route-mismatch), and frames built by
  misc/pot/potref.py and injected next to the egress: genuine, corrupted proof (one bit),
  bypass (right routeid, the proof misses the hop of the node that was skipped) and stripped

the measured traffic goes to loopbacks that the igp does not advertise: only the pot tunnels and
plain static routes reach them. the igp labels its traffic (segment routing); a headend switched
such a label without the ip lookup that leads into its pot route until ADR-0008 phase 2, so the
traffic is routed hop by hop without labels up to the headend, and the replies up to the tail;
polkahet12 to 15 test the labelled case

every test also:
  - checks the counters before the measured phase (r2@pre in the .pot), so the measured
    phase starts only once the tunnels and profiles are seen working: installed, and the
    egress profile already passing the warm up traffic
  - marks the start of the measured phase with a frame of ethertype 0x88b6 from r1 and r10
  - captures r1 and r10 eth1; run with P4VETH_PCAP=<dir> (misc/pot/p4veth.sh) the dataplane
    ports are captured too, and misc/pot/pothop.py checks routeid, proof and ttl on every hop
    against misc/pot/potref.py, from the plan this file exports (plans())
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import potref  # noqa: E402

# (node id, java router, dataplane router or None, backend)
NODES = [(1, "r1", None, None), (2, "r2", "r3", "pcap"), (3, "r4", "r5", "dpdk"),
         (4, "r6", "r7", "xsk"), (5, "r8", "r9", "xdp"), (6, "r10", None, None)]
JAVA = [r for (k, r, d, be) in NODES]
CONTROLLERS = [r for (k, r, d, be) in NODES if d is not None]
ALG = 0x01
TTL = 64
MARKER = 0x88b6


def rname(k):
    return NODES[k - 1][1]


def is_dp(k):
    return NODES[k - 1][2] is not None


def backend(k):
    return NODES[k - 1][3] or "java"


def jmac(k):
    return "%02d%02d" % (k, k)


def dmac(k):
    return "%02d%02d" % (k + 10, k + 10)


def macb(m):
    return bytes(4) + bytes.fromhex(m)


def lo(k, n, v6=False):
    return ("4321::%d%02d" % (n, k)) if v6 else ("2.2.2.%d%02d" % (n, k))


def lsrp(k, srbase=None):
    """srbase (ipv4, ipv6) fixes the segment routing labels: base plus the node index"""
    s = ""
    for (i, afi, rid) in ((0, "4", "4.4.4.%d" % k), (1, "6", "6.6.6.%d" % k)):
        b = "" if srbase is None else " base %d" % srbase[i]
        s += "router lsrp%s 1\n vrf v1\n router %s\n segrout 10 %d%s\n justadvert lo0\n justadvert lo1\n exit\n" % (afi, rid, k, b)
    return s


def loops(k, extra):
    s = ""
    for n in (1, 2):
        s += "int lo%d\n vrf for v1\n ipv4 addr %s 255.255.255.255\n ipv6 addr %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n exit\n" % (n - 1, lo(k, n), lo(k, n, True))
    # the measured destinations: never advertised, reachable only through the pot tunnels and
    # the static routes of the plan
    for (name, a4, a6) in extra:
        s += "int %s\n vrf for v1\n ipv4 addr %s 255.255.255.255\n" % (name, a4)
        if a6:
            s += " ipv6 addr %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n" % a6
        s += " exit\n"
    return s


def dataif(name, k, link, left):
    """a data interface of polka node k on chain link 'link' (between nodes link and link+1)"""
    h = 2 if left else 1
    return ("int %s\n vrf for v1\n ipv4 addr 1.1.%d.%d 255.255.255.0\n ipv6 addr 1234:%d::%d ffff:ffff::\n ipv6 ena\n mpls enable\n"
            " polka enable %d 65536 10\n polka pot crc4ever-crc32c\n router lsrp4 1 ena\n router lsrp6 1 ena\n exit\n") % (name, link, h, link, h, k)


def profile(name, pid, path=None, policy=None):
    s = "pot-profile %s\n id %d\n" % (name, pid)
    if path is not None:
        s += " vrf v1\n path %s\n" % " ".join(path)
    if policy is not None:
        s += " policy %s\n" % policy
    return s + " exit\n"


def tunnel(num, dst, domain, prof, v6, host, net4="1.1.11"):
    """polka tunnel; by default the forward and the backward tunnel share 1.1.11.0/24 or 1234:12::/32"""
    s = "int tun%d\n tun sou lo0\n tun dest %s\n" % (num, dst)
    if domain:
        s += " tun domain %s\n" % " ".join(domain)
    s += " tun vrf v1\n tun mod polka\n"
    if prof:
        s += " tun pot-profile %s\n" % prof
    s += " vrf for v1\n"
    if v6:
        s += " ipv6 addr 1234:12::%d ffff:ffff::\n" % host
    else:
        s += " ipv4 addr %s.%d 255.255.255.0\n" % (net4, host)
    return s + " exit\n"


class Plan:
    """what each java router gets in addition, and what pothop.py needs to check the captures"""

    def __init__(self, name):
        self.name = name
        self.extra = {}
        self.ports = {}
        self.loops = {}
        self.flows = []
        self.legacy = []
        self.measured = []
        self.inject = []
        self.shows = []
        self.srbase = None

    def add(self, r, s):
        self.extra[r] = self.extra.get(r, "") + s

    def show_any(self, r, cmd, alias):
        """any 'show <cmd>' on r, filed under alias"""
        self.shows.append((alias, r, cmd))
        return "%s output show %s\n" % (r, cmd)

    def show(self, r, cmd, alias=None):
        """'show polka pot <cmd>' on r, filed under alias (r@pre for a snapshot) in the .pot"""
        self.shows.append((alias or r, r, cmd))
        return "%s output show polka pot %s\n" % (r, cmd)

    def meta(self):
        # the node of each dataplane shell in this test (pothop.py names captures by shell)
        return {"name": self.name, "flows": self.flows, "legacy": self.legacy,
                "measured": self.measured, "inject": self.inject,
                "shells": {be: k for (k, r, d, be) in NODES if be}}


def toward(plan, a, b, a4, a6):
    """plain static routes to a4 and a6 at every node from a towards b, b excluded: the igp
    routes carry segment routing labels, which a dataplane would switch without the ip lookup
    that leads a headend into its pot route (or a tail into its tunnel back)"""
    step = 1 if b > a else -1
    j = a
    while j != b:
        link, h = (j, 2) if step == 1 else (j - 1, 1)
        if a4:
            plan.add(rname(j), "ipv4 route v1 %s 255.255.255.255 1.1.%d.%d\n" % (a4, link, h))
        if a6:
            plan.add(rname(j), "ipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:%d::%d\n" % (a6, link, h))
        j += step


def ids(k):
    return [lo(n, 1) for n in k], [lo(n, 1, True) for n in k]


def pot_path(plan, head, tail, base, hops, near4, near6, far4, far6):
    """pot tunnels from java router 'head' (polka node hops[0]) to 'tail' (node hops[-1]) with
    profile ids base and base + 1 (h4/h6 at the headend, e4/e6 at the egress), plain polka
    tunnels back; the traffic between near and far is routed into them both ways"""
    fwd4, fwd6 = ids(hops[1:])
    rev4, rev6 = ids(list(reversed(hops))[1:])
    plan.add(head, profile("h4", base) + profile("h6", base + 1))
    plan.add(head, tunnel(1, lo(hops[-1], 1), fwd4[:-1], "h4", False, 1) + tunnel(2, lo(hops[-1], 1, True), fwd6[:-1], "h6", True, 1))
    plan.add(tail, profile("e4", base, fwd4) + profile("e6", base + 1, fwd6))
    plan.add(tail, tunnel(3, lo(hops[0], 1), rev4[:-1], None, False, 2) + tunnel(4, lo(hops[0], 1, True), rev6[:-1], None, True, 2))
    plan.ports[head] = ["tun1", "tun2"]
    plan.ports[tail] = ["tun3", "tun4"]
    plan.add(head, "ipv4 route v1 %s 255.255.255.255 1.1.11.2\nipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::2\n" % (far4, far6))
    plan.add(tail, "ipv4 route v1 %s 255.255.255.255 1.1.11.1\nipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::1\n" % (near4, near6))
    plan.flows.append({"profiles": [base, base + 1], "head": hops[0], "path": hops[1:]})
    plan.legacy.append({"head": hops[-1], "path": list(reversed(hops))[1:]})
    region = list(hops)
    for (a, b) in ((near4, far4), (near6, far6)):
        plan.measured.append({"src": a, "dst": b, "region": region})
        plan.measured.append({"src": b, "dst": a, "region": region})


def java_router(k, r, link, left, mac, plan):
    s = "addrouter %s\nint eth1 eth 0000.0000.%s $%d%s$ $%d%s$\n!\n" % (r, mac, link, "b" if left else "a", link, "a" if left else "b")
    s += "vrf def v1\n rd 1:1\n label-mode per-prefix\n exit\n"
    s += loops(k, plan.loops.get(r, []))
    s += lsrp(k, plan.srbase)
    s += dataif("eth1", k, link, left)
    s += plan.extra.get(r, "")
    return s + "!\n\n"


# the device ports a dataplane shell is given for sdn1 and sdn2, when not 1 and 2: the Tofino 2
# model reserves ports 1 (recirculation), 2 (cpu) and 6 (packet generator)
EXPORT_PORTS = {"tof2v": (8, 9)}


def dport(r, p):
    """the dataplane port number of sdn<p> (1 or 2) of the controller r"""
    for (k, rr, d, be) in NODES:
        if rr == r:
            return EXPORT_PORTS.get(be, (1, 2))[p - 1]
    return p


def controller(k, r, d, be, mac, dm, plan):
    m1 = 20 + 2 * k
    m2 = m1 + 1
    s = "addrouter %s\nint eth1 eth 0000.0000.%s $%da$ $%db$\nint eth2 eth 0000.0000.%s $%db$ $%da$\n!\n" % (r, mac, m1, m1, mac, m2, m2)
    s += "vrf def v1\n rd 1:1\n label-mode per-prefix\n exit\nvrf def v9\n rd 1:1\n exit\n"
    s += "int lo9\n vrf for v9\n ipv4 addr 10.10.10.227 255.255.255.255\n exit\n"
    s += "int eth1\n vrf for v9\n ipv4 addr 10.11.12.254 255.255.255.0\n exit\nint eth2\n exit\n"
    s += ("server dhcp4 eth1\n pool 10.11.12.1 10.11.12.99\n gateway 10.11.12.254\n netmask 255.255.255.0\n dns-server 10.10.10.227\n"
          " domain-name p4l\n static 0000.0000.%s 10.11.12.111\n interface eth1\n vrf v9\n exit\n") % dm
    s += loops(k, [])
    s += lsrp(k, plan.srbase)
    s += dataif("sdn1", k, k - 1, True)
    s += dataif("sdn2", k, k, False)
    s += plan.extra.get(r, "")
    p1, p2 = EXPORT_PORTS.get(be, (1, 2))
    s += "server p4lang p4\n interconnect eth2\n export-vrf v1\n export-port sdn1 %d 10\n export-port sdn2 %d 10\n" % (p1, p2)
    for t in plan.ports.get(r, []):
        s += " export-port %s dynamic\n" % t
    s += " vrf v9\n exit\n!\n\n"
    s += "addother %s controller %s v9 9080 - feature %s polka\n" % (d, r, be)
    s += "int eth1 eth 0000.0000.%s $%db$ $%da$\n" % (dm, m1, m1)
    s += "int eth2 eth 0000.0000.%s $%da$ $%db$\n" % (dm, m2, m2)
    s += "int eth3 eth 0000.0000.%s $%db$ $%da$\n" % (dm, k - 1, k - 1)
    s += "int eth4 eth 0000.0000.%s $%da$ $%db$\n" % (dm, k, k)
    return s + "!\n!\n\n"


def topology(plan):
    s = ""
    for (k, r, d, be) in NODES:
        if d is None:
            left = k != 1
            link = k - 1 if left else k
            s += java_router(k, r, link, left, jmac(k), plan)
        else:
            s += controller(k, r, d, be, jmac(k), dmac(k), plan)
    return s


# tofino-model and bf_switchd take about a minute to start before the forwarder connects; the
# tpings of the convergence retry for seconds only
TOFINO_START_MS = 150000


# the tester sends "reload in 5" to every router at boot (userTester, addrouter), so a router
# stops 5 minutes into a test (#83); a test that runs longer (a tofino dataplane that starts
# again: TOFINO_START_MS twice) moves the reload of every router to RELOAD_MINUTES first
RELOAD_MINUTES = 15
RELOAD_NOTE = "longer than 5 minutes: every router moves the tester's scheduled reload to %d minutes (#83)" % RELOAD_MINUTES


def backend(k):
    return [be for (n, r, d, be) in NODES if n == k][0]


def reload_window():
    s = ""
    for r in JAVA:
        s += "%s send reload in %d\n%s send y\n" % (r, RELOAD_MINUTES, r)
    return s + "\n"


def converge():
    s = ""
    if any(be == "tof2v" for (k, r, d, be) in NODES):
        s += "sleep %d\n" % TOFINO_START_MS
    for r in JAVA:
        for (k, r2, d, be) in NODES:
            for v6 in (False, True):
                s += "%s tping 100 10 %s vrf v1 sou lo0\n" % (r, lo(k, 1, v6))
        s += "\n"
    return s


def header(name, desc, comments):
    s = "description p4lang: %s\n\n" % desc
    for c in comments + ["generated by misc/pot/genhet.py"]:
        s += "! %s\n" % c
    return s + "\n"


def hexs(b):
    return " ".join("%02x" % x for x in b)


def marker(name, k):
    """the frame that marks the start of the measured phase, from java end k to its neighbour"""
    nb = 2 if k == 1 else 5
    pay = ("tc-het measured phase %s" % name).encode()
    pay += bytes(max(0, 46 - len(pay)))
    return "%s send packet inject ethernet1 %s\n" % (rname(k), hexs(macb(dmac(nb)) + macb(jmac(k)) + struct.pack(">H", MARKER) + pay))


def marker_end(name, k):
    """the frame that ends the measured phase (pothop.py: what follows is the after phase)"""
    nb = 2 if k == 1 else 5
    pay = ("tc-het measured end %s" % name).encode()
    pay += bytes(max(0, 46 - len(pay)))
    return "%s send packet inject ethernet1 %s\n" % (rname(k), hexs(macb(dmac(nb)) + macb(jmac(k)) + struct.pack(">H", MARKER) + pay))


def measured_start(plan):
    """clear the counters, start the java captures and mark the start of the measured phase"""
    s = ""
    for r in JAVA:
        s += "%s send clear polka pot counters\n" % r
    for r in JAVA:
        s += "%s sync\n" % r
    for k in (1, 6):
        s += "%s pcap eth1 ../binTmp/%s-%s-eth1.pcap\n%s sync\n" % (rname(k), plan.name, rname(k), rname(k))
    for k in (1, 6):
        s += marker(plan.name, k)
    return s


def checks(plan, expects, after=None):
    """the final counters and install tables, then after (a function returning test text, which
    may file more shows), then the output block"""
    s = ""
    for r in CONTROLLERS:
        s += plan.show(r, "counters")
        s += plan.show(r, "install")
    for r in ("r1", "r10"):
        s += plan.show(r, "counters")
    if after is not None:
        s += after()
    s += "\noutput ../binTmp/%s.pot\npot-test %s\n" % (plan.name, plan.name)
    for e in expects:
        s += "pot-expect %s\n" % e
    cur = None
    for i, (alias, r, cmd) in enumerate(plan.shows):
        if alias != cur:
            s += "pot-router %s\n" % alias
            cur = alias
        s += "<!>show:%d\n" % i
    return s + "!\n"


ZERO_EGR = "fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0"
ZERO_DPP = "fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 missing=0"
ZERO_PRT = "ttl-expired=0 malformed=0 unsupported=0"
ZERO_SRV = "fail=0 no-ack=0 stale=0 unknown=0 mismatch=0 invalid=0"


def snapshot(plan, javas):
    """the state before the measured phase, filed as r@pre: the install tables (with the
    dataplane counters, which a dataplane reports as totals) of every controller, and the
    counters of the java routers named"""
    s = ""
    for r in CONTROLLERS:
        s += plan.show(r, "install", r + "@pre")
    for r in javas:
        s += plan.show(r, "counters", r + "@pre")
    return s


def no_java_fallback():
    """no controller handles proof of transit in java: its sdn ports count nothing, every
    message it sent was acknowledged"""
    exp = []
    for r in CONTROLLERS:
        for p in (1, 2):
            exp.append("%s sdn%d transit=0 %s unknown-profile=0" % (r, p, ZERO_PRT))
        exp.append("%s p4 %s" % (r, ZERO_SRV))
    return exp


def transit_checks(r, port):
    """a dataplane transit node: its own counters move on the ingress port, not on the other"""
    other = 3 - port
    return ["%s port:%d d:transit>0 %s" % (r, dport(r, port), ZERO_PRT),
            "%s port:%d transit=0 %s" % (r, dport(r, other), ZERO_PRT),
            "%s potport:%d:-:-:- state=installed" % (r, dport(r, port))]


def path_ports(hops):
    """the dataplane transit nodes of a path and the port the pot frames enter them on"""
    port = 1 if hops[-1] > hops[0] else 2
    return [(rname(k), port) for k in hops[1:-1]]


def mpls4(labels, inner):
    """an mpls frame body: ethertype 0x8847, the label stack (ttl 64), then the ipv4 packet"""
    b = struct.pack(">H", 0x8847)
    for i, lab in enumerate(labels):
        b += struct.pack(">I", (lab << 12) | ((1 if i == len(labels) - 1 else 0) << 8) | 64)
    return b + inner


def upstream_inject(hops, body):
    """a frame into the headend hops[0] from the node before it: a java end sends it from its
    ethernet1, a dataplane's controller out of the dataplane port (packet out, so that node
    does not process it)"""
    h = hops[0]
    d = 1 if hops[1] > h else -1
    u = h - d
    if u in (1, 6):
        return "%s send packet inject ethernet1 %s\n" % (rname(u), hexs(macb(dmac(h)) + macb(jmac(u)) + body))
    return "%s send packet inject %s %s\n" % (rname(u), "sdn2" if h > u else "sdn1", hexs(macb(dmac(h)) + macb(dmac(u)) + body))


SR_ADJ = 9


COVER4, COVER6 = ("3.3.3.0", "255.255.255.0"), ("4321:3::", "ffff:ffff::")


def covering(plan, a, b):
    """ADR-0009 phase 4: an aggregate of the measured destination (3.3.3.0/24, 4321:3::/32) by
    plain ip next hops at every node from a towards b, b excluded: if the protected prefix lost
    its key at the headend, this route would carry it plain to its destination"""
    step = 1 if b > a else -1
    j = a
    while j != b:
        link, h = (j, 2) if step == 1 else (j - 1, 1)
        plan.add(rname(j), "ipv4 route v1 %s %s 1.1.%d.%d\n" % (COVER4 + (link, h)))
        plan.add(rname(j), "ipv6 route v1 %s %s 1234:%d::%d\n" % (COVER6 + (link, h)))
        j += step


def cover_events(plan, head, tail, src, hops, base, far4, far6):
    """ADR-0009 phase 4, after the measured phase (pothop.py checks the after phase: the
    measured traffic must not cross the protected region as plain ip): with the covering route
    present, the headend's pot tunnels go down and up again (test 1), then its controller
    closes the dataplane connection and p4veth.sh (P4VETH_RESTART) starts the dataplane again
    (tests 3 and 4); returns the test text and the expectations"""
    exp = []
    a = "".join(marker_end(plan.name, k) for k in (1, 6))
    a += plan.show(head, "protect", head + "@steady")
    # test 1: the pot tunnels down: the guard punts the protected prefixes, java drops them
    a += "%s send conf t\n" % head
    for t in ("tunnel1", "tunnel2"):
        a += "%s send interface %s\n%s send shutdown\n%s send exit\n" % (head, t, head, head)
    a += "%s send end\nsleep 5000\n" % head
    for d in (far4, far6):
        a += "%s tping 0 10 %s vrf v1 sou lo1\n" % (src, d)
    a += "sleep 1000\n"
    a += plan.show(head, "install", head + "@down") + plan.show(head, "protect", head + "@down")
    exp += ["%s@down !potroute4:1:%d:01:0:%s/32" % (head, base, far4),
            "%s@down !potroute6:1:%d:01:0:%s/128" % (head, base + 1, far6),
            "%s@down v1:4:%s/32 java=guard d@steady:guard-drop>0" % (head, far4),
            "%s@down v1:6:%s/128 java=guard d@steady:guard-drop>0" % (head, far6),
            "%s@down p4:4:1:%s/32 kind=punt reason=withdrawn" % (head, far4),
            "%s@down p4:6:1:%s/128 kind=punt reason=withdrawn" % (head, far6)]
    a += "%s send conf t\n" % head
    for t in ("tunnel1", "tunnel2"):
        a += "%s send interface %s\n%s send no shutdown\n%s send exit\n" % (head, t, head, head)
    a += "%s send end\n" % head
    for d in (far4, far6):
        a += "%s tping 100 30 %s vrf v1 sou lo1\n" % (src, d)
    a += "sleep 3000\n"
    a += plan.show(head, "install", head + "@up") + plan.show(head, "protect", head + "@up")
    exp += ["%s@up potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, far4),
            "%s@up potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, far6),
            "%s@up p4:4:1:%s/32 kind=pot reason=installed" % (head, far4),
            "%s@up p4:6:1:%s/128 kind=pot reason=installed" % (head, far6)]
    # tests 3 and 4: the dataplane connection closed, the dataplane started again; the traffic
    # through the reconnection is sent unchecked (0-100): pothop.py checks its frames
    a += plan.show_any(head, "p4lang p4 status", head + "@conn1")
    a += "%s send clear p4lang p4\n" % head
    for d in (far4, far6, far4, far6):
        a += "%s tping 0-100 3 %s vrf v1 sou lo1\n" % (src, d)
    # the gate of polkahet16 to 19: both tunnel directions answer through their tunnels, then
    # the measured destinations; a tofino dataplane starts cold again (model and bf_switchd)
    a += "sleep %d\n" % (TOFINO_START_MS if backend(hops[0]) == "tof2v" else 10000)
    a += "%s tping 100 30 1.1.11.2 vrf v1\n%s tping 100 30 1234:12::2 vrf v1\n" % (head, head)
    a += "%s tping 100 30 1.1.11.1 vrf v1\n%s tping 100 30 1234:12::1 vrf v1\nsleep 6000\n" % (tail, tail)
    for d in (far4, far6):
        a += "%s tping 100 60 %s vrf v1 sou lo1\n" % (src, d)
    a += "sleep 3000\n"
    for d in (far4, far6):
        a += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    a += "sleep 2000\n"
    a += plan.show_any(head, "p4lang p4 status | include .", head + "@conn2")
    exp += ["%s@conn2 reconn d@conn1:value=1" % head]
    a += plan.show(head, "install | include .", head + "@post") + plan.show(head, "protect | include .", head + "@post")
    exp += ["%s@post potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, far4),
            "%s@post potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, far6),
            "%s@post p4:4:1:%s/32 kind=pot reason=installed" % (head, far4),
            "%s@post p4:6:1:%s/128 kind=pot reason=installed" % (head, far6),
            "%s@post p4 fail=0 no-ack=0 stale=0 unknown=0 mismatch=0 invalid=0" % head]
    # a dataplane egress has its profile counters (dpprof) in "install", a java one in "counters"
    if is_dp(hops[-1]):
        a += plan.show(tail, "install | include .", tail + "@post")
        exp += ["%s@post prof:1:%d fail=0 route-mismatch=0 missing=0" % (tail, base),
                "%s@post prof:1:%d fail=0 route-mismatch=0 missing=0" % (tail, base + 1)]
    else:
        a += plan.show(tail, "counters | include .", tail + "@post")
        exp += ["%s@post e4 fail=0 route-mismatch=0 missing=0" % tail, "%s@post e6 fail=0 route-mismatch=0 missing=0" % tail]
    return a, exp


def role_test(name, desc, hops, base, first, last, comments, sr=False, stacks=False, reconnect=False, restore=False, cover=False):
    """the measured traffic from the loopback lo1 of java end 'first' to a loopback of java end
    'last' that only the pot tunnels reach crosses a pot path from hops[0] to hops[-1]; with sr,
    the headend also routes lo1 of 'last' into the pot tunnels, a destination that the igp
    advertises with a segment routing label: the traffic to it reaches the headend labelled
    (ADR-0008: the headend steers that label into its pot route, phase 1 asserted the bypass)"""
    plan = Plan(name)
    head, tail = rname(hops[0]), rname(hops[-1])
    src = rname(first)
    near4, near6, far4, far6 = lo(first, 2), lo(first, 2, True), "3.3.3.1", "4321:3::1"
    plan.loops[rname(last)] = [("lo3", far4, far6)]
    pot_path(plan, head, tail, base, hops, near4, near6, far4, far6)
    sr4, sr6 = lo(last, 2), lo(last, 2, True)
    lab4, lab6 = SR_BASE[0] + last, SR_BASE[1] + last
    if sr:
        plan.srbase = SR_BASE
        plan.add(head, "ipv4 route v1 %s 255.255.255.255 1.1.11.2\nipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::2\n" % (sr4, sr6))
        for (a, b) in ((near4, sr4), (near6, sr6)):
            plan.measured.append({"src": a, "dst": b, "region": list(hops)})
    if stacks:
        # the headend's adjacency sid towards hops[1], and a source for the stack that stays mpls
        plan.add(head, "int %s\n router lsrp4 1 segrout %d\n exit\n" % ("sdn2" if hops[1] > hops[0] else "sdn1", SR_ADJ))
        plan.measured.append({"src": lo(first, 1), "dst": sr4, "region": list(hops), "expect": "bypass"})
    if restore:
        for (a, b, lab) in ((near4, sr4, lab4), (near6, sr6, lab6)):
            plan.measured.append({"src": a, "dst": b, "region": list(hops), "expect": "bypass", "phase": "after", "labels": [lab]})
    toward(plan, first, hops[0], far4, far6)
    toward(plan, hops[-1], last, far4, far6)
    toward(plan, last, hops[-1], near4, near6)
    if cover:
        covering(plan, hops[0], last)
        for (a, b) in ((near4, far4), (near6, far6)):
            plan.measured.append({"src": a, "dst": b, "region": list(hops), "phase": "after"})
    s = header(name, desc, comments)
    s += topology(plan)
    if cover and backend(hops[0]) == "tof2v":
        s += reload_window()
    s += converge()
    # the tunnels first: a tping retries until it succeeds, so before the polka tunnels are up
    # end to end the traffic would pass on the plain igp route and never see proof of transit.
    # the far end of a tunnel answers only through the tunnel; then the potroutes get time to
    # be acknowledged, and a warm up runs
    s += "%s tping 100 10 1.1.11.2 vrf v1\n%s tping 100 10 1234:12::2 vrf v1\n" % (head, head)
    s += "%s tping 100 10 1.1.11.1 vrf v1\n%s tping 100 10 1234:12::1 vrf v1\nsleep 3000\n" % (tail, tail)
    for d in (far4, far6):
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    if reconnect:
        # the headend's controller closes its dataplane connection; p4veth.sh (P4VETH_RESTART)
        # starts the dataplane again, which connects and gets every entry again
        s += plan.show_any(head, "p4lang p4 status", head + "@conn1")
        # its install table before the reconnection: the operation numbers of the first
        # connection, to tell its operations from those of the new one (#99)
        s += plan.show(head, "install", head + "@conn1")
        # DIAGNOSTIC ONLY (#103, not to be merged): log the igp neighbors and the polka tunnel
        # polls of the headend from here on, to see why its pot route is down for 10 s
        s += "%s send conf t\n%s send logging milliseconds\n%s send logging buffered debug 100000\n%s send end\n" % (head, head, head, head)
        s += "%s send clear logging\n%s send debug client polka\n" % (head, head)
        s += "%s send clear p4lang p4\nsleep 10000\n" % head
        # the gate again: both tunnel directions answer through their tunnels before the
        # measured phase (a reconnection may take the igp and the tunnels down for a while)
        s += "%s tping 100 30 1.1.11.2 vrf v1\n%s tping 100 30 1234:12::2 vrf v1\n" % (head, head)
        s += "%s tping 100 30 1.1.11.1 vrf v1\n%s tping 100 30 1234:12::1 vrf v1\nsleep 6000\n" % (tail, tail)
        for d in (far4, far6):
            s += "%s tping 100 30 %s vrf v1 sou lo1\n" % (src, d)
        s += "sleep 3000\n"
        s += plan.show_any(head, "p4lang p4 status | include .", head + "@conn2")
        # DIAGNOSTIC ONLY (#103): guard transitions, lsrp neighbors and polka tunnel polls
        s += plan.show_any(head, "logging | include pot", head + "@logpot")
        s += plan.show_any(head, "logging | include neighbor", head + "@logigp")
        s += plan.show_any(head, "logging | include clntPolka", head + "@logtun")
    # the gate: the state before the measured phase, checked as r@pre
    pre = []
    s += snapshot(plan, [] if is_dp(hops[-1]) else [tail])
    if is_dp(hops[0]):
        pre += ["%s@pre potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, far4),
                "%s@pre potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, far6)]
        if sr:
            pre += ["%s@pre potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, sr4),
                    "%s@pre potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, sr6)]
    if is_dp(hops[-1]):
        pre += ["%s@pre potprof:1:%d:01:0 state=installed" % (tail, base),
                "%s@pre potprof:1:%d:01:0 state=installed" % (tail, base + 1),
                "%s@pre prof:1:%d pass>0" % (tail, base), "%s@pre prof:1:%d pass>0" % (tail, base + 1)]
    else:
        pre += ["%s@pre e4 pass>0" % tail, "%s@pre e6 pass>0" % tail]
    s += "\n" + measured_start(plan)
    for d in (far4, far6):
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    for d in (far4, far6):
        s += "%s tping 100 10 %s vrf v1 sou lo1 size 1468\n" % (src, d)
    if sr:
        # labelled with the node sid of 'last' up to the headend, which steers it into its pot
        # route: pothop.py asserts it is pot on every hop of the region
        for d in (sr4, sr6):
            s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    if stacks:
        # [node sid of hops[1], node sid of last]: the top label is not steered, it stays mpls
        # (a remaining bypass); [adjacency sid of the headend, node sid of last]: the headend
        # pops its own adjacency sid and steers the label below, so it is pot
        s += upstream_inject(hops, mpls4([SR_BASE[0] + hops[1], lab4], icmp4(lo(first, 1), sr4, 0x5101, 1)))
        s += upstream_inject(hops, mpls4([SR_BASE[0] + SR_ADJ, lab4], icmp4(near4, sr4, 0x5102, 1)))
    s += "sleep 3000\n"
    exp = pre
    if is_dp(hops[0]):
        exp += ["%s potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, far4),
                "%s potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, far6),
                "%s !potroute4:1:%s/32" % (head, far4),
                "%s !potroute6:1:%s/128" % (head, far6)]
        if sr:
            exp += ["%s potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, sr4),
                    "%s potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, sr6),
                    "%s !potroute4:1:%s/32" % (head, sr4),
                    "%s !potroute6:1:%s/128" % (head, sr6),
                    "%s %d vrf=v1 afi=4 prefixes=%s/32 previous=swap out-label=%d dataplanes=p4:mylabel" % (head, lab4, sr4, lab4),
                    "%s %d vrf=v1 afi=6 prefixes=%s/128 previous=swap out-label=%d dataplanes=p4:mylabel" % (head, lab6, sr6, lab6),
                    "%s !%d" % (head, SR_BASE[0] + hops[1]), "%s !%d" % (head, SR_BASE[1] + hops[1])]
            if stacks:
                exp += ["%s !%d" % (head, SR_BASE[0] + SR_ADJ)]
            if reconnect:
                exp += ["%s@conn2 reconn d@conn1:value=1" % head,
                        "%s@pre %d vrf=v1 afi=4 dataplanes=p4:mylabel" % (head, lab4),
                        "%s@pre %d vrf=v1 afi=6 dataplanes=p4:mylabel" % (head, lab6)]
    if is_dp(hops[-1]):
        exp += ["%s potprof:1:%d:01:0 state=installed" % (tail, base),
                "%s potprof:1:%d:01:0 state=installed" % (tail, base + 1),
                "%s prof:1:%d d:pass>0 %s" % (tail, base, ZERO_DPP),
                "%s prof:1:%d d:pass>0 %s" % (tail, base + 1, ZERO_DPP),
                "%s e4 pass=0 %s" % (tail, ZERO_EGR),
                "%s e6 pass=0 %s" % (tail, ZERO_EGR),
                "%s port:%d transit=0" % (tail, dport(tail, 1)), "%s port:%d transit=0" % (tail, dport(tail, 2))]
    else:
        exp += ["%s e4 pass>0 %s" % (tail, ZERO_EGR), "%s e6 pass>0 %s" % (tail, ZERO_EGR)]
    for (r, port) in path_ports(hops):
        exp += transit_checks(r, port)
    exp += no_java_fallback()
    if reconnect:
        # no stale check on the headend's controller (#99): around a reconnection a potroute
        # can change again before the restarted dataplane answers its first send, and
        # potInstall then counts that late answer as stale, by design; every answer still
        # arrives (no-ack=0), is valid, and every entry ends installed (the checks above)
        exp = [("%s p4 fail=0 no-ack=0 unknown=0 mismatch=0 invalid=0" % head)
               if e == "%s p4 %s" % (head, ZERO_SRV) else e for e in exp]
    after = None
    if restore:
        # after the measured phase: the pot profiles leave the headend's tunnels; nothing is
        # protected any more, so the labels go back to their swap, the labelled traffic
        # crosses as mpls with the node sid of 'last' (pothop.py, after phase) and is delivered
        exp += ["%s@post !%d" % (head, lab4), "%s@post !%d" % (head, lab6)]

        def after():
            a = "".join(marker_end(plan.name, k) for k in (1, 6))
            a += "%s send conf t\n" % head
            a += "%s send interface tunnel1\n%s send no tunnel pot-profile h4\n%s send exit\n" % (head, head, head)
            a += "%s send interface tunnel2\n%s send no tunnel pot-profile h6\n%s send exit\n" % (head, head, head)
            a += "%s send end\nsleep 5000\n" % head
            for d in (sr4, sr6):
                a += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
            a += "sleep 2000\n"
            a += plan.show(head, "install | include .", head + "@post")
            return a
    if cover:
        def after():
            a, more = cover_events(plan, head, tail, src, hops, base, far4, far6)
            exp.extend(more)
            return a
    return name, s + "\n" + checks(plan, exp, after), plan.meta()


def het01():
    return role_test("p4lang-polkahet01", "polka proof of transit across java, pcap, dpdk, xsk and xdp, java headend and egress",
                     [1, 2, 3, 4, 5, 6], 101, 1, 6, [
                         "TC-HET (issue #51): one chain of six polka nodes, every one a different implementation",
                         "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java); r2, r4, r6, r8 control the dataplanes",
                         "r1 encapsulates crc4ever in java, every dataplane updates the proof in transit (c engine",
                         "over libpcap, dpdk and af_xdp, then the ebpf program) and r10 verifies it in java",
                         "expected: r10 counts pass and nothing else for both profiles; each dataplane counts transit",
                         "on its port 1 while the java transit counters of its controller stay at zero (no software",
                         "fallback); the replies come back over plain polka tunnels (legacy polka over the same chain)"])


def het02():
    return role_test("p4lang-polkahet02", "polka proof of transit from a pcap headend through dpdk and xsk to an xdp egress",
                     [2, 3, 4, 5], 201, 1, 6, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01",
                         "r2 exports its pot tunnels to the pcap dataplane r3 as potroute: the c engine encapsulates",
                         "r1's traffic to r10; dpdk (r5) and af_xdp (r7) update the proof in transit; the ebpf",
                         "dataplane r9 verifies it against the potprof r8 exported, then routes the inner packet to r10",
                         "expected: both potroutes installed on r2 and none in software; r8's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r5 and r7 count transit on port 1"])


def het03():
    return role_test("p4lang-polkahet03", "polka proof of transit from an xdp headend through xsk and dpdk to a pcap egress",
                     [5, 4, 3, 2], 301, 6, 1, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01, in the reverse direction",
                         "r8 exports its pot tunnels to the ebpf dataplane r9 as potroute: the ebpf program encapsulates",
                         "r10's traffic to r1; af_xdp (r7) and dpdk (r5) update the proof in transit, entering on",
                         "port 2; the pcap dataplane r3 verifies it against the potprof r2 exported",
                         "expected: both potroutes installed on r8 and none in software; r2's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r7 and r5 count transit on port 2"])


def het04():
    return role_test("p4lang-polkahet04", "polka proof of transit from a dpdk headend through xsk and xdp to a java egress",
                     [3, 4, 5, 6], 401, 1, 6, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01",
                         "r4 exports its pot tunnels to the dpdk dataplane r5: the c engine over dpdk encapsulates",
                         "r1's traffic to r10; af_xdp (r7) and ebpf (r9) update the proof; r10 verifies it in java",
                         "expected: both potroutes installed on r4 and none in software; r10 counts pass and nothing",
                         "else; r7 and r9 count transit on port 1, the java transit counters stay at zero"])


def het05():
    return role_test("p4lang-polkahet05", "polka proof of transit from an xsk headend through dpdk and pcap to a java egress",
                     [4, 3, 2, 1], 501, 6, 1, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01, in the reverse direction",
                         "r6 exports its pot tunnels to the af_xdp dataplane r7: the c engine over af_xdp encapsulates",
                         "r10's traffic to r1; dpdk (r5) and pcap (r3) update the proof; r1 verifies it in java",
                         "expected: both potroutes installed on r6 and none in software; r1 counts pass and nothing",
                         "else; r5 and r3 count transit on port 2, the java transit counters stay at zero"])


def het06():
    return role_test("p4lang-polkahet06", "polka proof of transit from a java headend through pcap to a dpdk egress",
                     [1, 2, 3], 601, 1, 6, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01",
                         "r1 encapsulates in java, the pcap dataplane r3 updates the proof, the dpdk dataplane r5",
                         "verifies it against the potprof r4 exported and routes the inner packet on to r10",
                         "expected: r4's dataplane profiles count pass and nothing else, its java profiles zero;",
                         "r3 counts transit on port 1"])


def het07():
    return role_test("p4lang-polkahet07", "polka proof of transit from a java headend through xdp to an xsk egress",
                     [6, 5, 4], 701, 6, 1, [
                         "TC-HET (issue #51): the topology of p4lang-polkahet01, in the reverse direction",
                         "r10 encapsulates in java, the ebpf dataplane r9 updates the proof, the af_xdp dataplane r7",
                         "verifies it against the potprof r6 exported and routes the inner packet on to r1",
                         "expected: r6's dataplane profiles count pass and nothing else, its java profiles zero;",
                         "r9 counts transit on port 2"])


# ---- ADR-0008: labelled traffic steered at a dataplane headend

SR_BASE = (16000, 17000)

STACK_COMMENTS = [
    "label stacks injected into the headend from the node before it, in the measured phase:",
    " - [node sid of the next node, node sid of the far end]: the top label is not steered, the",
    "   frame crosses as mpls (a remaining bypass; pothop.py: expected bypass, from lo0)",
    " - [the headend's adjacency sid %d (index %d), node sid of the far end]: the headend pops its" % (16000 + 9, 9),
    "   own adjacency sid and steers the label below, the frame is pot like the labelled pings",
    "the steer rows list neither the adjacency sid nor the next node's sid"]

SR_COMMENTS = [
    "ADR-0008: the headend also routes lo1 of the far java end into the pot tunnels (a potroute,",
    "installed); the igp advertises that address with a segment routing label (node sid of the",
    "far end, labels fixed: base %d and %d plus the node index), so the traffic to it reaches" % SR_BASE,
    "the headend labelled; the headend steers that label (mylabel: pop, ip lookup in v1), the",
    "potroute takes it, and it is pot on every hop: the steer row of show polka pot install says",
    "so, and misc/pot/pothop.py checks it with the unadvertised loopback in the same run",
    "phase 1 asserted the bypass here; its evidence stays in docs/research/pot/evidence/adr-0008-phase1/"]


def het12():
    return role_test("p4lang-polkahet12", "segment routing labels steered at a pcap pot headend (ADR-0008)",
                     [2, 3, 4, 5], 1201, 1, 6, ["TC-HET (issue #51): the topology of p4lang-polkahet01, roles of polkahet02"] + SR_COMMENTS + STACK_COMMENTS, sr=True, stacks=True)


def het13():
    return role_test("p4lang-polkahet13", "segment routing labels steered at a dpdk pot headend (ADR-0008)",
                     [3, 4, 5, 6], 1301, 1, 6, ["TC-HET (issue #51): the topology of p4lang-polkahet01, roles of polkahet04"] + SR_COMMENTS + STACK_COMMENTS, sr=True, stacks=True)


def het14():
    return role_test("p4lang-polkahet14", "segment routing labels steered at an xsk pot headend (ADR-0008)",
                     [4, 3, 2, 1], 1401, 6, 1, ["TC-HET (issue #51): the topology of p4lang-polkahet01, roles of polkahet05"] + SR_COMMENTS + STACK_COMMENTS, sr=True, stacks=True)


def het15():
    return role_test("p4lang-polkahet15", "segment routing labels steered at an xdp pot headend (ADR-0008)",
                     [5, 4, 3, 2], 1501, 6, 1, ["TC-HET (issue #51): the topology of p4lang-polkahet01, roles of polkahet03"] + SR_COMMENTS + STACK_COMMENTS, sr=True, stacks=True)


RECONNECT_COMMENTS = [
    "ADR-0008 requirement 6, the dataplane reconnection, and the original label action restored",
    "after the pot profile is removed; run with P4VETH_RESTART set (misc/pot/p4veth.sh), so the",
    "dataplane starts again when its controller closes the connection:",
    " - before the gate, the headend's controller clears its p4lang connection; show p4lang p4",
    "   status counts one more negotiation; the gate then sees the potroutes installed again",
    "   and the steered labels sent again as mylabel, and the measured phase is pot as in",
    "   polkahet12 to 15",
    " - after the measured phase (end marker), the profiles leave the headend's tunnels: no",
    "   label is steered any more, and the labelled traffic crosses as mpls with the node sid",
    "   of the far end, delivered (pothop.py, after phase)"]


def het16():
    return role_test("p4lang-polkahet16", "label steering across a pcap dataplane reconnection, and its removal (ADR-0008)",
                     [2, 3, 4, 5], 1601, 1, 6, ["TC-HET (issue #51): the roles of polkahet12"] + SR_COMMENTS + RECONNECT_COMMENTS,
                     sr=True, reconnect=True, restore=True)


def het17():
    return role_test("p4lang-polkahet17", "label steering across a dpdk dataplane reconnection, and its removal (ADR-0008)",
                     [3, 4, 5, 6], 1701, 1, 6, ["TC-HET (issue #51): the roles of polkahet13"] + SR_COMMENTS + RECONNECT_COMMENTS,
                     sr=True, reconnect=True, restore=True)


def het18():
    return role_test("p4lang-polkahet18", "label steering across an xsk dataplane reconnection, and its removal (ADR-0008)",
                     [4, 3, 2, 1], 1801, 6, 1, ["TC-HET (issue #51): the roles of polkahet14"] + SR_COMMENTS + RECONNECT_COMMENTS,
                     sr=True, reconnect=True, restore=True)


def het19():
    return role_test("p4lang-polkahet19", "label steering across an xdp dataplane reconnection, and its removal (ADR-0008)",
                     [5, 4, 3, 2], 1901, 6, 1, ["TC-HET (issue #51): the roles of polkahet15"] + SR_COMMENTS + RECONNECT_COMMENTS,
                     sr=True, reconnect=True, restore=True)


# ---- negatives

def icmp4(src, dst, ident, seq):
    """an ipv4 icmp echo request with valid checksums"""
    def csum(b):
        if len(b) % 2:
            b += b"\0"
        s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
        while s >> 16:
            s = (s & 0xffff) + (s >> 16)
        return (~s) & 0xffff
    pay = b"tc-het potref"
    icmp = struct.pack(">BBHHH", 8, 0, 0, ident, seq) + pay
    icmp = icmp[:2] + struct.pack(">H", csum(icmp)) + icmp[4:]
    a = bytes(int(x) for x in src.split("."))
    b = bytes(int(x) for x in dst.split("."))
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(icmp), ident, 0, 64, 1, 0) + a + b
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    return ip + icmp


def craft(path, prof, inner, bypass):
    """the frame (from the ethertype on) that reaches the egress path[-1], computed by
    potref.py alone: built at the headend, then every transit node in turn, except the one
    before the egress when it is bypassed"""
    frame = potref.headend(ALG, prof, 0, path, TTL, 0x0800, inner)
    hops = path[:-2] if bypass else path[:-1]
    for n in hops:
        res, why, nxt, out = potref.receive(n, (ALG,), None, frame)
        assert res == "forward", (n, res, why)
        frame = out
    return frame


def deviation(path, other):
    """a path the profile authorises instead of the real one: without the first transit
    node, or with node 'other' added when there is none"""
    return path[1:] if len(path) > 1 else [other] + path


def neg_test(num, egress):
    name = "p4lang-polkahet%02d" % num
    plan = Plan(name)
    base = num * 100
    tail = rname(egress)
    left = [1] + list(range(2, egress + 1))
    right = [6] + list(range(5, egress - 1, -1))
    # route A (enforce) has transit nodes on the side with more of them, route B (monitor)
    # comes from the other java end
    a_hops, b_hops = (right, left) if egress <= 3 else (left, right)
    routes = []
    exp = []
    pre = []
    s_tun = ""
    for (ri, hops, policy) in ((1, a_hops, "enforce"), (2, b_hops, "monitor")):
        head = hops[0]
        target = 6 if head == 1 else 1
        path = hops[1:]
        dev = deviation(path, egress + 1 if head == 1 else egress - 1)
        ok_id, dv_id = base + 10 * (ri - 1), base + 10 * (ri - 1) + 1
        okn, dvn = ("ea", "da") if ri == 1 else ("eb", "db")
        p4, _ = ids(path)
        d4, _ = ids(dev)
        plan.add(tail, profile(okn, ok_id, p4, policy) + profile(dvn, dv_id, d4, policy))
        hr = rname(head)
        plan.add(hr, profile("h%s" % okn, ok_id) + profile("h%s" % dvn, dv_id))
        src = lo(head, 2)
        scen = []
        for (si, kind, prof) in ((1, "ok", "h" + okn), (2, "strip", None), (3, "dev", "h" + dvn)):
            tn = 10 * ri + si
            tgt = "3.3.3.%d" % tn
            plan.add(hr, tunnel(tn, lo(egress, 1), p4[:-1], prof, False, 1, "1.1.%d" % (40 + tn)))
            plan.add(hr, "ipv4 route v1 %s 255.255.255.255 1.1.%d.2\n" % (tgt, 40 + tn))
            plan.loops.setdefault(rname(target), []).append(("lo%d" % tn, tgt, None))
            toward(plan, egress, target, tgt, None)
            plan.measured.append({"src": src, "dst": tgt, "region": hops})
            scen.append((kind, tn, tgt))
        plan.flows.append({"profiles": [ok_id, dv_id], "head": head, "path": path})
        plan.legacy.append({"head": head, "path": path})
        # injected frames: next to the egress, from the node before it (a dataplane: its
        # controller sends them out of the port, so the node does not process them) or the
        # java headend when there is no transit node
        inner = icmp4(src, scen[0][2], 0x7000 + 10 * ri, 1)
        genuine = craft(path, ok_id, inner, False)
        frames = [("genuine", genuine, "pass")]
        corrupt = bytearray(genuine)
        corrupt[33] ^= 0x01
        frames.append(("corrupted", bytes(corrupt), "fail"))
        if len(path) > 1:
            frames.append(("bypass", craft(path, ok_id, inner, True), "fail"))
        stripped = bytes.fromhex("8842") + genuine[2:4] + genuine[4:6] + genuine[6:22] + inner
        frames.append(("stripped", stripped, "missing"))
        prof = {"id": ok_id, "alg": ALG, "epoch": 0, "policy": policy, "path": path}
        if len(path) > 1:
            u = path[-2]
            irtr, ifc, smac = rname(u), "sdn2" if egress > u else "sdn1", dmac(u)
        else:
            u = head
            irtr, ifc, smac = rname(head), "ethernet1", jmac(head)
        inj = ""
        nfail = 0
        for (kind, fr, want) in frames:
            got = potref.receive(egress, (ALG,), prof, fr)
            assert got[1] == want, (name, kind, got[:2], want)
            nfail += want == "fail"
            wire = macb(dmac(egress)) + macb(smac) + fr
            inj += "%s send packet inject %s %s\n" % (irtr, ifc, hexs(wire))
            plan.inject.append({"kind": kind, "frame": fr.hex(), "sender": u, "receiver": egress,
                                "profile": ok_id, "expect": "%s %s" % (got[0], got[1])})
        routes.append((ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc))
        exp += ["%s potprof:1:%d:01:0 state=installed" % (tail, ok_id),
                "%s potprof:1:%d:01:0 state=installed" % (tail, dv_id),
                "%s prof:1:%d d:pass>0 fail=%d d:fail=%d route-mismatch=0 stale-epoch=0 alg-mismatch=0 d:missing>0" % (tail, ok_id, nfail, nfail),
                "%s prof:1:%d pass=0 fail=0 d:route-mismatch>0 stale-epoch=0 alg-mismatch=0 missing=0" % (tail, dv_id),
                "%s %s pass=0 %s" % (tail, okn, ZERO_EGR), "%s %s pass=0 %s" % (tail, dvn, ZERO_EGR)]
        pre += ["%s@pre potprof:1:%d:01:0 state=installed" % (tail, ok_id),
                "%s@pre potprof:1:%d:01:0 state=installed" % (tail, dv_id),
                "%s@pre prof:1:%d pass>0" % (tail, ok_id)]
        for (r, port) in path_ports(hops):
            exp += transit_checks(r, port)
    exp += ["%s port:%d transit=0" % (tail, dport(tail, 1)), "%s port:%d transit=0" % (tail, dport(tail, 2))]
    exp += no_java_fallback()
    be = backend(egress)
    com = ["TC-HET (issue #51): the topology of p4lang-polkahet01; negative scenarios at a %s egress" % be,
           "%s (%s) verifies two routes: route A from %s in enforce (profiles ea %d, da %d)" % (NODES[egress - 1][2], tail, rname(routes[0][1][0]), routes[0][5], routes[0][6]),
           "and route B from %s in monitor (eb %d, db %d); ea and eb name the real path, da and db" % (rname(routes[1][1][0]), routes[1][5], routes[1][6]),
           "a deviation of it; the headends send to loopbacks of the java router at the other end:",
           " tun11/tun21 pot with ea/eb: delivered, pass",
           " tun12/tun22 plain polka on the protected route (pot stripped): missing, A drops, B delivers",
           " tun13/tun23 pot with da/db, whose path is not the route: route-mismatch, A drops, B delivers",
           "frames computed by misc/pot/potref.py, injected once each next to the egress (counted exactly):"]
    for (ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc) in routes:
        com.append(" route %s, by %s %s, profile %d:" % ("AB"[ri - 1], irtr, ifc, ok_id))
        for (kind, fr, want) in frames:
            body = fr[30:34].hex() if fr[:2] == b"\x88\xb5" else "-"
            com.append("  %-9s ttl %d proof %s -> %s" % (kind, fr[3], body, want))
    com.append("expected: the egress dataplane gives every verdict, its java profiles and the java transit")
    com.append("counters of every controller stay at zero; route A pings fail where B's succeed")
    desc = "polka proof of transit negatives at a %s egress, enforce and monitor" % be
    s = header(name, desc, com)
    s += topology(plan) + converge()
    # the gate: the correct tunnels deliver through the egress, both policies
    for (ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc) in routes:
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (rname(hops[0]), scen[0][2])
    s += "sleep 3000\n"
    for (ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc) in routes:
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (rname(hops[0]), scen[0][2])
    s += snapshot(plan, [])
    s += "\n" + measured_start(plan)
    for (ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc) in routes:
        hr = rname(hops[0])
        for (kind, tn, tgt) in scen:
            pct = 100 if kind == "ok" or policy == "monitor" else 0
            s += "%s tping %d 10 %s vrf v1 sou lo1\n" % (hr, pct, tgt)
    for (ri, hops, policy, scen, inj, ok_id, dv_id, okn, dvn, nfail, frames, irtr, ifc) in routes:
        s += inj + "%s sync\n" % irtr
    s += "sleep 3000\n"
    return name, s + "\n" + checks(plan, pre + exp), plan.meta()


def het08():
    return neg_test(8, 2)


def het09():
    return neg_test(9, 3)


def het10():
    return neg_test(10, 4)


def het11():
    return neg_test(11, 5)


# issue #61, B4: BMv2 (misc/p4bmv2, forwarder.py --polka --pot, the bmv2v shell of
# misc/pot/p4veth.sh) at node 4 in place of xsk, in every role; tests 01 to 19 are not changed
BMV2_NODE = (4, "r6", "r7", "bmv2v")


def bmv2(gen):
    """the test of gen with the BMv2 dataplane at node 4"""
    def run():
        saved = NODES[3]
        NODES[3] = BMV2_NODE
        try:
            return gen()
        finally:
            NODES[3] = saved
    run.__name__ = gen.__name__
    return run


B4_CHAIN = "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (bmv2) - r9 (xdp) - r10 (java); r2, r4, r6, r8 control the dataplanes"


@bmv2
def het20():
    return role_test("p4lang-polkahet20", "polka proof of transit across java, pcap, dpdk, bmv2 and xdp, java headend and egress",
                     [1, 2, 3, 4, 5, 6], 2001, 1, 6, [
                         "TC-HET with BMv2 (issue #61, B4): the chain of p4lang-polkahet01 with BMv2 in place of xsk",
                         B4_CHAIN,
                         "r1 encapsulates crc4ever in java, pcap, dpdk, bmv2 (router.p4, crc32_custom) and xdp update",
                         "the proof in transit and r10 verifies it in java",
                         "expected: r10 counts pass and nothing else; each dataplane counts transit on its port 1",
                         "while the java transit counters of its controller stay at zero (no software fallback)"])


@bmv2
def het21():
    return role_test("p4lang-polkahet21", "polka proof of transit from a bmv2 headend through dpdk and pcap to a java egress",
                     [4, 3, 2, 1], 2101, 6, 1, [
                         "TC-HET with BMv2 (issue #61, B4), in the reverse direction",
                         B4_CHAIN,
                         "r6 exports its pot tunnels to BMv2 (r7) as potroute: router.p4 encapsulates r10's traffic",
                         "to r1; dpdk (r5) and pcap (r3) update the proof; r1 verifies it in java",
                         "expected: both potroutes installed on r6 and none in software; r1 counts pass and nothing",
                         "else; r5 and r3 count transit on port 2, the java transit counters stay at zero"])


@bmv2
def het22():
    return role_test("p4lang-polkahet22", "polka proof of transit from a pcap headend through dpdk and bmv2 to an xdp egress",
                     [2, 3, 4, 5], 2201, 1, 6, [
                         "TC-HET with BMv2 (issue #61, B4)",
                         B4_CHAIN,
                         "r2 exports its pot tunnels to the pcap dataplane r3 as potroute; dpdk (r5) and BMv2 (r7)",
                         "update the proof in transit; the ebpf dataplane r9 verifies it against the potprof of r8",
                         "expected: both potroutes installed on r2 and none in software; r8's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r5 and r7 count transit on port 1"])


@bmv2
def het23():
    return role_test("p4lang-polkahet23", "polka proof of transit from an xdp headend through bmv2 and dpdk to a pcap egress",
                     [5, 4, 3, 2], 2301, 6, 1, [
                         "TC-HET with BMv2 (issue #61, B4), in the reverse direction",
                         B4_CHAIN,
                         "r8 exports its pot tunnels to the ebpf dataplane r9 as potroute; BMv2 (r7) and dpdk (r5)",
                         "update the proof in transit, entering on port 2; the pcap dataplane r3 verifies it",
                         "expected: both potroutes installed on r8 and none in software; r2's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r7 and r5 count transit on port 2"])


@bmv2
def het24():
    return role_test("p4lang-polkahet24", "polka proof of transit from a java headend through pcap and dpdk to a bmv2 egress",
                     [1, 2, 3, 4], 2401, 1, 6, [
                         "TC-HET with BMv2 (issue #61, B4)",
                         B4_CHAIN,
                         "r1 encapsulates in java, pcap (r3) and dpdk (r5) update the proof, BMv2 (r7) verifies it",
                         "against the potprof r6 exported and routes the inner packet on to r10",
                         "expected: r6's dataplane profiles count pass and nothing else, its java profiles zero;",
                         "r3 and r5 count transit on port 1"])


@bmv2
def het25():
    return neg_test(25, 4)


# issue #17: Tofino (misc/p4bf, the Tofino 2 proof of transit profile c-polka-pot-t2.sh on
# tofino-model, the tof2v shell of misc/pot/p4veth.sh) at node 4 and BMv2 at node 5, in every
# role; the chain of polkahet20 to 25 with Tofino in place of BMv2 and BMv2 in place of xdp,
# so that the two P4 targets are neighbours and the tests need no root (no xsk, no xdp).
# Tofino 2, not the Tofino 1 profile: the igp of the chain labels its traffic (segment
# routing), and the Tofino 1 profile has no MPLS (it drops the labelled pings to its
# controller's loopback). Its controller exports ports 8 and 9 (EXPORT_PORTS)
TOFINO_NODE = (4, "r6", "r7", "tof2v")
BMV2_NEXT = (5, "r8", "r9", "bmv2v")


def tofino(gen):
    """the test of gen with Tofino at node 4 and BMv2 at node 5"""
    def run():
        saved = (NODES[3], NODES[4])
        NODES[3], NODES[4] = TOFINO_NODE, BMV2_NEXT
        try:
            return gen()
        finally:
            NODES[3], NODES[4] = saved
    run.__name__ = gen.__name__
    return run


T_CHAIN = "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (tofino) - r9 (bmv2) - r10 (java); r2, r4, r6, r8 control the dataplanes"


@tofino
def het26():
    return role_test("p4lang-polkahet26", "polka proof of transit across java, pcap, dpdk, tofino and bmv2, java headend and egress",
                     [1, 2, 3, 4, 5, 6], 2601, 1, 6, [
                         "TC-HET with Tofino (issue #17): tofino-model with the Tofino 2 proof of transit profile",
                         T_CHAIN,
                         "r1 encapsulates crc4ever in java, pcap, dpdk, tofino (bf_router.p4, CRC-32C hash) and bmv2",
                         "update the proof in transit and r10 verifies it in java",
                         "expected: r10 counts pass and nothing else; each dataplane counts transit on its port 1",
                         "while the java transit counters of its controller stay at zero (no software fallback)"])


@tofino
def het27():
    return role_test("p4lang-polkahet27", "polka proof of transit from a tofino headend through dpdk and pcap to a java egress",
                     [4, 3, 2, 1], 2701, 6, 1, [
                         "TC-HET with Tofino (issue #17), in the reverse direction",
                         T_CHAIN,
                         "r6 exports its pot tunnels to Tofino (r7) as potroute: bf_router.p4 encapsulates r10's",
                         "traffic to r1; dpdk (r5) and pcap (r3) update the proof; r1 verifies it in java",
                         "expected: both potroutes installed on r6 and none in software; r1 counts pass and nothing",
                         "else; r5 and r3 count transit on port 2, the java transit counters stay at zero"])


@tofino
def het28():
    return role_test("p4lang-polkahet28", "polka proof of transit from a pcap headend through dpdk and tofino to a bmv2 egress",
                     [2, 3, 4, 5], 2801, 1, 6, [
                         "TC-HET with Tofino (issue #17)",
                         T_CHAIN,
                         "r2 exports its pot tunnels to the pcap dataplane r3 as potroute; dpdk (r5) and Tofino (r7)",
                         "update the proof in transit; BMv2 (r9) verifies it against the potprof of r8",
                         "expected: both potroutes installed on r2 and none in software; r8's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r5 and r7 count transit on port 1"])


@tofino
def het29():
    return role_test("p4lang-polkahet29", "polka proof of transit from a bmv2 headend through tofino and dpdk to a pcap egress",
                     [5, 4, 3, 2], 2901, 6, 1, [
                         "TC-HET with Tofino (issue #17), in the reverse direction",
                         T_CHAIN,
                         "r8 exports its pot tunnels to BMv2 (r9) as potroute; Tofino (r7) and dpdk (r5) update the",
                         "proof in transit, entering on port 2; the pcap dataplane r3 verifies it",
                         "expected: both potroutes installed on r8 and none in software; r2's dataplane profiles count",
                         "pass and nothing else while its java profiles stay at zero; r7 and r5 count transit on port 2"])


@tofino
def het30():
    return role_test("p4lang-polkahet30", "polka proof of transit from a java headend through pcap and dpdk to a tofino egress",
                     [1, 2, 3, 4], 3001, 1, 6, [
                         "TC-HET with Tofino (issue #17)",
                         T_CHAIN,
                         "r1 encapsulates in java, pcap (r3) and dpdk (r5) update the proof, Tofino (r7) verifies it",
                         "against the potprof r6 exported and routes the inner packet on to r10",
                         "expected: r6's dataplane profiles count pass and nothing else, its java profiles zero;",
                         "r3 and r5 count transit on port 1"])


@tofino
def het31():
    return neg_test(31, 4)


# ADR-0009 phase 4: the covering-route variants. Every test puts a dataplane at the headend and
# an aggregate of the measured destination (3.3.3.0/24, 4321:3::/32) by plain ip next hops from
# the headend to the destination, which would carry the protected prefixes plain if their key
# disappeared at the headend. After the measured phase, the headend's pot tunnels go down and up
# again, then its controller closes the dataplane connection and the dataplane starts again
# (P4VETH_RESTART); pothop.py checks that the measured traffic never crosses the protected
# region as plain ip in that phase either, and the expectations show the guard holding the keys
COVER_NOTE = ["ADR-0009 phase 4 (#67): a covering route, 3.3.3.0/24 and 4321:3::/32 by plain ip next hops from",
              "the headend to the destination, would carry the protected prefixes plain if their key disappeared",
              "after the measured phase: the headend's pot tunnels down (the guard punts the prefixes, java drops",
              "them: no reply, guard-drop counted, kind=punt reason=withdrawn), up again (potroute back), then",
              "clear p4lang p4: the dataplane restarts (P4VETH_RESTART) and gets the guard first, then the potroute",
              "expected: pothop.py finds no measured frame crossing the region plain in any phase"]


def cover_test(num, desc, hops, first, last, chain):
    note = COVER_NOTE[:1] + [chain] + COVER_NOTE[1:]
    if backend(hops[0]) == "tof2v":
        note += [RELOAD_NOTE]
    return role_test("p4lang-polkahet%02d" % num, desc, hops, num * 100 + 1, first, last, note,
                     cover=True)


def het32():
    return cover_test(32, "covering route, pcap headend through dpdk and xsk to an xdp egress, tunnel down and dataplane restart",
                      [2, 3, 4, 5], 1, 6, "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java)")


def het33():
    return cover_test(33, "covering route, dpdk headend through pcap to a java egress, tunnel down and dataplane restart",
                      [3, 2, 1], 6, 1, "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java)")


def het34():
    return cover_test(34, "covering route, xsk headend through xdp to a java egress, tunnel down and dataplane restart",
                      [4, 5, 6], 1, 6, "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java)")


def het35():
    return cover_test(35, "covering route, xdp headend through xsk and dpdk to a pcap egress, tunnel down and dataplane restart",
                      [5, 4, 3, 2], 6, 1, "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java)")


@bmv2
def het36():
    return cover_test(36, "covering route, bmv2 headend through dpdk and pcap to a java egress, tunnel down and switch restart",
                      [4, 3, 2, 1], 6, 1, B4_CHAIN)


@tofino
def het37():
    return cover_test(37, "covering route, tofino headend through dpdk and pcap to a java egress, tunnel down and switch restart",
                      [4, 3, 2, 1], 6, 1, T_CHAIN)


GENERATORS = (het01, het02, het03, het04, het05, het06, het07, het08, het09, het10, het11,
              het12, het13, het14, het15, het16, het17, het18, het19,
              het20, het21, het22, het23, het24, het25,
              het26, het27, het28, het29, het30, het31,
              het32, het33, het34, het35, het36, het37)


def plans():
    """test name -> what pothop.py checks: flows, legacy paths, measured traffic, injected frames"""
    return {name: meta for (name, text, meta) in (g() for g in GENERATORS)}


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "cfg"
    for gen in GENERATORS:
        name, text, meta = gen()
        with open(os.path.join(out, name + ".tst"), "w") as f:
            f.write(text)
        print("wrote %s" % name)


if __name__ == "__main__":
    main()
