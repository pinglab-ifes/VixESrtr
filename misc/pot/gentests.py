#!/usr/bin/env python3
"""Generate the mpls-polkapot*.tst self-tests (slice 4 of issue #12).

usage: python3 misc/pot/gentests.py cfg

Topology of mpls-polkapot01 to 08 (mpls-polkapot09 builds its own chain):

    r1 ------ r2
    |       /  |
    |     /    |
    |   /      |
    r3 ------ r4

Links: L1 r1-r2, L2 r2-r3, L3 r3-r4, L4 r2-r4, L5 r1-r3.
"""
import os
import sys

LINKS = [(1, 2, 1), (2, 3, 2), (3, 4, 3), (2, 4, 4), (1, 3, 5)]


def ifaces(k):
    """interfaces of router k: list of (ifnum, link, peer, first)"""
    res = []
    n = 0
    for (a, b, l) in LINKS:
        if k == a:
            n += 1
            res.append((n, l, b, True))
        elif k == b:
            n += 1
            res.append((n, l, a, False))
    return res


def ifname(k, peer):
    for (n, l, p, f) in ifaces(k):
        if p == peer:
            return n
    raise Exception("no link r%d-r%d" % (k, peer))


def net(a, b):
    a, b = min(a, b), max(a, b)
    return "%d%d" % (a, b)


def router(k, pot=True, algs="crc4ever-crc32c", metric=None, extra="", idx=None, maxi=10, srbase=None, adj=None, loops=""):
    """one router: loopbacks, lsrp4/6 with segment routing, polka on every link;
    idx is the polka node index (default: the router number), maxi the polka domain size;
    srbase (ipv4 base, ipv6 base) fixes the segment routing labels (base + index), adj gives
    the adjacency sid index of the link to a peer, loops are more loopbacks (text) and their
    names are advertised too"""
    metric = metric or {}
    adj = adj or {}
    idx = k if idx is None else idx
    mac = ("%d" % k) * 4
    s = "addrouter r%d\n" % k
    for (n, l, p, f) in ifaces(k):
        s += "int eth%d eth 0000.0000.%s $%d%s$ $%d%s$\n" % (n, mac, l, "a" if f else "b", l, "b" if f else "a")
    s += "!\n"
    s += "vrf def v1\n rd 1:1\n exit\n"
    # advertise loopbacks and links only: a tunnel address must be reachable through its tunnel alone
    adv = " justadvert lo0\n" + "".join(" justadvert eth%d\n" % n for (n, l, p, f) in ifaces(k))
    for ln in loops.splitlines():
        if ln.startswith("int lo") and "noadvert" not in ln:
            adv += " justadvert %s\n" % ln.split()[1]
    loops = loops.replace(" noadvert", "")
    # lo0 first: justadvert needs the interface to exist
    s += "int lo0\n vrf for v1\n ipv4 addr 2.2.2.%d 255.255.255.255\n ipv6 addr 4321::%d ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n exit\n" % (k, k)
    s += loops
    b4, b6 = ("", "") if srbase is None else (" base %d" % srbase[0], " base %d" % srbase[1])
    s += "router lsrp4 1\n vrf v1\n router 4.4.4.%d\n segrout %d %d%s\n%s exit\n" % (k, maxi, idx, b4, adv)
    s += "router lsrp6 1\n vrf v1\n router 6.6.6.%d\n segrout %d %d%s\n%s exit\n" % (k, maxi, idx, b6, adv)
    for (n, l, p, f) in ifaces(k):
        s += "int eth%d\n vrf for v1\n" % n
        s += " ipv4 addr 1.1.%s.%d 255.255.255.0\n" % (net(k, p), k)
        s += " ipv6 addr 1234:%s::%d ffff:ffff::\n" % (net(k, p), k)
        s += " mpls enable\n polka enable %d 65536 %d\n" % (idx, maxi)
        if pot:
            s += " polka pot %s\n" % algs
        s += " router lsrp4 1 ena\n router lsrp6 1 ena\n"
        if p in metric:
            s += " router lsrp4 1 metric %d\n router lsrp6 1 metric %d\n" % (metric[p], metric[p])
        if p in adj:
            s += " router lsrp4 1 segrout %d\n router lsrp6 1 segrout %d\n" % (adj[p], adj[p])
        s += " exit\n"
    s += extra
    s += "!\n\n"
    return s


def profile(name, pid, path=None, policy=None, epoch=None, alg=None, vrf=True):
    s = "pot-profile %s\n id %d\n" % (name, pid)
    if alg:
        s += " algorithm %s\n" % alg
    if vrf:
        s += " vrf v1\n"
    if path:
        s += " path %s\n" % path
    if policy:
        s += " policy %s\n" % policy
    if epoch is not None:
        s += " epoch %d\n" % epoch
    s += " exit\n"
    return s


def tunnel(num, dst, domain, prof=None, v4=None, v6=None, extra=""):
    s = "interface tun%d\n tunnel vrf v1\n tunnel source loopback0\n" % num
    s += " tunnel destination %s\n tunnel domain-name %s\n tunnel mode polka\n" % (dst, domain)
    if prof:
        s += " tunnel pot-profile %s\n" % prof
    s += " vrf forwarding v1\n"
    if v4:
        s += " ipv4 address %s 255.255.255.252\n" % v4
    if v6:
        s += " ipv6 address %s ffff::\n" % v6
    s += extra
    s += " exit\n"
    return s


def pair(num, dom_fwd, dom_rev, prof_fwd=None, prof_rev=None, v6=False, under6=False, mpls=False):
    """forward tunnel on r1 towards r4 and its reverse on r4; returns (r1 text, r4 text)"""
    ext = " mpls enable\n" if mpls else ""
    if under6:
        d4, d1 = "4321::4", "4321::1"
    else:
        d4, d1 = "2.2.2.4", "2.2.2.1"
    a = tunnel(num, d4, dom_fwd, prof_fwd, "3.3.%d.1" % num, "33%02d::1" % num if v6 else None, ext)
    b = tunnel(num, d1, dom_rev, prof_rev, "3.3.%d.2" % num, "33%02d::2" % num if v6 else None, ext)
    return a, b


class Test:
    def __init__(self, name, desc, comments):
        self.name = name
        self.desc = desc
        self.comments = comments
        self.routers = ""
        self.cmds = []
        self.outputs = []
        self.expects = []

    def cmd(self, s):
        self.cmds.append(s)

    def blank(self):
        self.cmds.append("")

    def converge(self, routers, v6=False, links=None, detour=()):
        """wait for the igp before measuring

        reachability is not enough: a polka headend recomputes its first hop
        every 5 seconds, and a route that went through another router while
        an adjacency was still coming up gives a real detour; under monitor
        a ping through the tunnel succeeds anyway, so it is no gate

        1. every router reaches every other loopback;
        2. every pair of neighbours reaches each other's loopback with ttl 1,
           so the shortest (direct) route is installed; for a pair in detour
           the direct route must not be used, so that ping must fail;
        3. wait longer than one headend recompute interval
        """
        links = links if links is not None else LINKS
        for a in routers:
            for b in routers:
                if a == b:
                    continue
                self.cmds.append("r%d tping 100 60 2.2.2.%d vrf v1 sou lo0" % (a, b))
                if v6:
                    self.cmds.append("r%d tping 100 60 4321::%d vrf v1 sou lo0" % (a, b))
        for (a, b, l) in links:
            if (a not in routers) or (b not in routers):
                continue
            for (x, y) in ((a, b), (b, a)):
                exp = 0 if ((x, y) in detour) or ((y, x) in detour) else 100
                self.cmds.append("r%d tping %d 60 2.2.2.%d vrf v1 sou lo0 ttl 1" % (x, exp, y))
                if v6:
                    self.cmds.append("r%d tping %d 60 4321::%d vrf v1 sou lo0 ttl 1" % (x, exp, y))
        self.cmds.append("sleep 7000")

    def clear(self, routers):
        """start counting from here: convergence noise stays out of the expectations"""
        for r in routers:
            self.cmds.append("%s send clear polka pot counters" % r)
            self.cmds.append("%s sync" % r)

    def pcap(self, r, ifn):
        """capture one interface into ../binTmp/<test>-<router>-eth<n>.pcap"""
        self.cmds.append("%s pcap eth%d ../binTmp/%s-%s-eth%d.pcap" % (r, ifn, self.name, r, ifn))
        self.cmds.append("%s sync" % r)

    def show(self, r, alias=None):
        """the counters of r, filed under alias (r@<moment>) for a snapshot taken earlier"""
        self.outputs.append(alias or r)
        # the tester ends an output at a marker named after the command, so a snapshot uses a
        # different text for the same table, or the next output of r would end at its marker
        self.cmds.append("%s output show polka pot counters%s" % (r, " | include ." if alias else ""))

    def show_cmd(self, r, cmd, alias):
        """any show of r filed under alias; the command text must differ from the other outputs of r"""
        self.outputs.append(alias)
        self.cmds.append("%s output show %s" % (r, cmd))

    def show_install(self, r, alias):
        """show polka pot install of r (the steer section among others), filed under alias"""
        self.outputs.append(alias)
        self.cmds.append("%s output show polka pot install | include ." % r)

    def expect(self, s):
        self.expects.append("pot-expect " + s)

    def text(self):
        s = "description %s\n\n" % self.desc
        for c in self.comments:
            s += ("! " + c).rstrip() + "\n"
        s += "\n" + self.routers
        s += "\n".join(self.cmds) + "\n\n"
        s += "output ../binTmp/%s.pot\n" % self.name
        s += "pot-test %s\n" % self.name
        for e in self.expects:
            s += e + "\n"
        for i, r in enumerate(self.outputs):
            s += "pot-router %s\n<!>show:%d\n" % (r, i)
        s += "!\n"
        return s


ZERO_PROF = ["fail=0", "route-mismatch=0", "stale-epoch=0", "alg-mismatch=0", "unresolved=0", "disabled=0", "missing=0"]
ZERO_IFC = ["ttl-expired=0", "malformed=0", "unsupported=0", "unknown-profile=0"]


def zero_prof(*keep):
    return " ".join([z for z in ZERO_PROF if z.split("=")[0] not in keep])


def t01():
    t = Test("mpls-polkapot01", "polka proof of transit: correct paths, both directions, ipv4 ipv6 mpls inner, ipv6 underlay", [
        "crc4ever-crc32c over r1-r2-r3-r4 and back over r4-r2-r1, policy enforce",
        "tun1: ipv4 underlay, ipv4 and ipv6 inner, mpls enabled for the pseudowire",
        "tun2: ipv6 underlay, ipv4 and ipv6 inner",
        "tun3: pseudowire (mpls inner) carried by tun1",
        "expected: every ping succeeds, egress profiles pass, nothing else counted",
    ])
    p1 = profile("fwd4", 101, "2.2.2.2 2.2.2.3 2.2.2.4") + profile("fwd6", 102, "4321::2 4321::3 4321::4")
    p1 += profile("rev4", 201, "2.2.2.2 2.2.2.1") + profile("rev6", 202, "4321::2 4321::1")
    a1, b1 = pair(1, "2.2.2.2 2.2.2.3", "2.2.2.2", "fwd4", "rev4", v6=True, mpls=True)
    a2, b2 = pair(2, "4321::2 4321::3", "4321::2", "fwd6", "rev6", v6=True, under6=True)
    pw1 = "int tun3\n tun sou tun1\n tun dest 3.3.1.2\n tun vrf v1\n tun key 4321\n tun mod pweompls\n vrf for v1\n ipv4 addr 3.3.3.1 255.255.255.252\n exit\n"
    pw4 = "int tun3\n tun sou tun1\n tun dest 3.3.1.1\n tun vrf v1\n tun key 4321\n tun mod pweompls\n vrf for v1\n ipv4 addr 3.3.3.2 255.255.255.252\n exit\n"
    t.routers = router(1, extra=p1 + a1 + a2 + pw1) + router(2) + router(3) + router(4, extra=p1 + b1 + b2 + pw4)
    pings = [("r1", "3.3.1.2"), ("r4", "3.3.1.1"), ("r1", "3301::2"), ("r4", "3301::1"),
             ("r1", "3.3.2.2"), ("r4", "3.3.2.1"), ("r1", "3302::2"), ("r4", "3302::1"),
             ("r1", "3.3.3.2"), ("r4", "3.3.3.1")]
    t.converge((1, 2, 3, 4), v6=True)
    for (src, dst) in pings:
        t.cmd("%s tping 100 30 %s vrf v1" % (src, dst))
    t.clear(("r1", "r2", "r3", "r4"))
    t.pcap("r4", ifname(4, 3))
    t.pcap("r4", ifname(4, 2))
    for (src, dst) in pings:
        t.cmd("%s tping 100 10 %s vrf v1" % (src, dst))
    t.blank()
    for r in ("r1", "r2", "r3", "r4"):
        t.show(r)
    t.expect("r4 fwd4 pass>0 " + zero_prof())
    t.expect("r4 fwd6 pass>0 " + zero_prof())
    t.expect("r1 rev4 pass>0 " + zero_prof())
    t.expect("r1 rev6 pass>0 " + zero_prof())
    t.expect("r2 ethernet1 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r2 ethernet3 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r3 ethernet1 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r3 ethernet3 transit=0 " + " ".join(ZERO_IFC))
    t.expect("r4 ethernet1 transit=0 " + " ".join(ZERO_IFC))
    t.expect("r1 ethernet1 transit=0 " + " ".join(ZERO_IFC))
    return t


def t_route(name, policy):
    neg = "0" if policy == "enforce" else "100"
    t = Test(name, "polka proof of transit: skipped, added and reordered nodes, policy %s" % policy, [
        "every tunnel from r1 to r4 has its own profile, so each scenario has its own counters",
        "tun1 correct: route r1-r2-r3-r4, profile corr expects r2 r3 r4",
        "tun2 skip:    route r1-r2-r4, profile skip expects r2 r3 r4 (r3 skipped)",
        "tun3 add:     route r1-r2-r3-r4, profile add expects r2 r4 (r3 added)",
        "tun4 reorder: route r1-r3-r2-r4, profile reorder expects r2 r3 r4",
        "the headend builds the routeid from its tunnel, the egress compares it with the one",
        "computed from its profile path: a mismatch counts route-mismatch",
        "expected with enforce: tun2-4 pings fail; with monitor: they succeed, counters are the same",
    ])
    p4 = profile("corr", 101, "2.2.2.2 2.2.2.3 2.2.2.4", policy) + profile("skip", 102, "2.2.2.2 2.2.2.3 2.2.2.4", policy)
    p4 += profile("add", 103, "2.2.2.2 2.2.2.4", policy) + profile("reorder", 104, "2.2.2.2 2.2.2.3 2.2.2.4", policy)
    p1 = profile("corr", 101) + profile("skip", 102) + profile("add", 103) + profile("reorder", 104)
    tun1, tun4 = "", ""
    for (n, dom, prf) in [(1, "2.2.2.2 2.2.2.3", "corr"), (2, "2.2.2.2", "skip"), (3, "2.2.2.2 2.2.2.3", "add"), (4, "2.2.2.3 2.2.2.2", "reorder")]:
        a, b = pair(n, dom, "2.2.2.2", prf, None)
        tun1 += a
        tun4 += b
    t.routers = router(1, extra=p1 + tun1) + router(2) + router(3) + router(4, extra=p4 + tun4)
    t.converge((1, 2, 3, 4))
    t.cmd("r1 tping 100 30 3.3.1.2 vrf v1")
    t.clear(("r2", "r3", "r4"))
    t.pcap("r4", ifname(4, 3))
    t.pcap("r4", ifname(4, 2))
    t.cmd("r1 tping 100 10 3.3.1.2 vrf v1")
    t.cmd("r1 tping %s 10 3.3.2.2 vrf v1" % neg)
    t.cmd("r1 tping %s 10 3.3.3.2 vrf v1" % neg)
    t.cmd("r1 tping %s 10 3.3.4.2 vrf v1" % neg)
    t.cmd("r1 tping 100 10 3.3.1.2 vrf v1")
    t.blank()
    for r in ("r2", "r3", "r4"):
        t.show(r)
    t.expect("r4 corr pass>0 " + zero_prof())
    for p in ("skip", "add", "reorder"):
        t.expect("r4 %s pass=0 route-mismatch>0 %s" % (p, zero_prof("route-mismatch")))
    t.expect("r3 ethernet3 transit>0 " + " ".join(ZERO_IFC))
    return t


def t04():
    t = Test("mpls-polkapot04", "polka proof of transit: detour with an intact routeid", [
        "the r1-r2 link gets a high igp metric, so r1 reaches its first hop r2 through r3",
        "tun1 has the correct routeid for r1-r2-r3-r4, but the packet goes r1-r3-r4 and r2 never sees it",
        "r3 decodes the same routeid, so the egress sees the expected routeid and a wrong proof",
        "tun2 is a control: route r1-r3-r4 with a matching profile",
        "expected: tun1 fails with proof failures and no route-mismatch, r2 transit stays 0",
    ])
    p4 = profile("corr", 101, "2.2.2.2 2.2.2.3 2.2.2.4") + profile("ctl", 102, "2.2.2.3 2.2.2.4")
    p1 = profile("corr", 101) + profile("ctl", 102)
    a1, b1 = pair(1, "2.2.2.2 2.2.2.3", "2.2.2.3", "corr", None)
    a2, b2 = pair(2, "2.2.2.3", "2.2.2.3", "ctl", None)
    t.routers = router(1, metric={2: 1000}, extra=p1 + a1 + a2) + router(2, metric={1: 1000}) + router(3) + router(4, extra=p4 + b1 + b2)
    t.converge((1, 2, 3, 4), detour=((1, 2),))
    t.cmd("r1 tping 100 30 3.3.2.2 vrf v1")
    t.clear(("r2", "r3", "r4"))
    t.pcap("r3", ifname(3, 1))
    t.pcap("r4", ifname(4, 3))
    t.cmd("r1 tping 100 10 3.3.2.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.1.2 vrf v1")
    t.cmd("r1 tping 100 10 3.3.2.2 vrf v1")
    t.blank()
    for r in ("r2", "r3", "r4"):
        t.show(r)
    t.expect("r4 corr pass=0 fail>0 " + zero_prof("fail"))
    t.expect("r4 ctl pass>0 " + zero_prof())
    t.expect("r2 ethernet1 transit=0")
    t.expect("r2 ethernet2 transit=0")
    t.expect("r2 ethernet3 transit=0")
    t.expect("r3 ethernet3 transit>0 " + " ".join(ZERO_IFC))
    return t


# frame generator for mpls-polkapot05, values from PotGen (freeRtr code):
# polynomials: 2=0x10003 3=0x10005 4=0x10009; route r2 r3 r4 -> routeid below
RID = bytes.fromhex("000000000000000000004003fff0401c")
PROOF = 0x9944875d
POLY4 = 0x10009


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) | b[i + 1]
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def inner():
    icmp = bytearray(b"\x08\x00\x00\x00\x50\x4f\x00\x01potprobe")
    c = csum(bytes(icmp))
    icmp[2], icmp[3] = c >> 8, c & 0xff
    ip = bytearray(b"\x45\x00" + (20 + len(icmp)).to_bytes(2, "big") + b"\x12\x34\x00\x00\x40\x01\x00\x00" + bytes([2, 2, 2, 1, 2, 2, 2, 4]))
    c = csum(bytes(ip))
    ip[10], ip[11] = c >> 8, c & 0xff
    return bytes(ip + icmp)


def frame(ver=0, rid=RID, pver=0x10, alg=1, blen=4, epoch=0, prof=101, body=None, cut=None):
    if body is None:
        body = PROOF.to_bytes(4, "big")
    eth = bytes.fromhex("000000004444" "000000003333" "88b5")
    polka = bytes([ver, 0x3e]) + b"\x08\x00" + rid
    pot = bytes([pver, alg, blen, epoch]) + prof.to_bytes(4, "big") + body
    f = eth + polka + pot + inner()
    if cut:
        f = f[:cut]
    return " ".join("%02x" % x for x in f)


def t05():
    t = Test("mpls-polkapot05", "polka proof of transit: corrupted metadata and modified routeid", [
        "r3 injects crafted frames towards r4 on the r3-r4 link, built from the values the",
        "freeRtr code computes for route r2 r3 r4 (routeid 000000000000000000004003fff0401c,",
        "crc4ever-crc32c proof 9944875d, profile 101, epoch 0), ipv4 icmp echo 2.2.2.1 -> 2.2.2.4 inside",
        "f0 genuine                                  -> pass",
        "f1 proof with one bit flipped               -> fail",
        "f2 routeid xor the r4 polynomial 0x10009    -> still ends at r4, route-mismatch",
        "f3 epoch 1                                  -> stale-epoch",
        "f4 profile 999                              -> unknown-profile",
        "f5 algorithm crc4ever-crc32c-rb             -> alg-mismatch",
        "f6 algorithm 0x7f                           -> unsupported",
        "f7 algorithm shamir-m31, not enabled on r4  -> unsupported",
        "f8 body length 8 for crc4ever-crc32c        -> malformed",
        "f9 pot version 2                            -> malformed",
        "f10 pot flags not zero                      -> malformed",
        "f11 profile 0                               -> malformed",
        "f12 polka version not zero                  -> malformed",
        "every frame is injected once, so the counters are exact",
    ])
    rid2 = bytearray(RID)
    x = POLY4.to_bytes(3, "big")
    for i in range(3):
        rid2[13 + i] ^= x[i]
    frames = [
        ("f0", frame()),
        ("f1", frame(body=(PROOF ^ 1).to_bytes(4, "big"))),
        ("f2", frame(rid=bytes(rid2))),
        ("f3", frame(epoch=1)),
        ("f4", frame(prof=999)),
        ("f5", frame(alg=2)),
        ("f6", frame(alg=0x7f)),
        ("f7", frame(alg=0x10, blen=8, body=b"\0" * 8)),
        ("f8", frame(blen=8, body=b"\0" * 8)),
        ("f9", frame(pver=0x20)),
        ("f10", frame(pver=0x11)),
        ("f11", frame(prof=0)),
        ("f12", frame(ver=1)),
    ]
    p4 = profile("corr", 101, "2.2.2.2 2.2.2.3 2.2.2.4")
    t.routers = router(1) + router(2) + router(3) + router(4, algs="crc4ever-crc32c crc4ever-crc32c-rb", extra=p4)
    # the profile path must resolve before the first frame arrives: r4 needs routes to r2 and r3
    t.converge((1, 2, 3, 4))
    t.clear(("r4",))
    t.pcap("r4", ifname(4, 3))
    for (n, f) in frames:
        t.cmd("! %s" % n)
        t.cmd("r3 send packet inject ethernet2 %s" % f)
        t.cmd("r3 sync")
    t.cmd("r4 tping 100 10 2.2.2.1 vrf v1 sou lo0")
    t.blank()
    t.show("r4")
    t.expect("r4 corr pass=1 fail=1 route-mismatch=1 stale-epoch=1 alg-mismatch=1 unresolved=0 disabled=0 missing=0")
    t.expect("r4 ethernet1 transit=0 ttl-expired=0 malformed=5 unsupported=2 unknown-profile=1")
    t.expect("r4 ethernet2 transit=0 " + " ".join(ZERO_IFC))
    return t


def t_policy(name, policy):
    mon = policy == "monitor"
    t = Test(name, "polka proof of transit: missing header, unknown profile, epoch, unresolved, algorithm, disabled, policy %s" % policy, [
        "tun1 missing:    legacy polka on the route of profile corr (pot header removed)",
        "tun2 unknown:    profile 300 is not configured on r4",
        "tun3 epoch:      headend epoch 2, egress epoch 1",
        "tun4 unresolved: egress profile path names 2.2.2.9, which has no route",
        "tun5 algorithm:  headend crc4ever-crc32c-rb, egress crc4ever-crc32c",
        "tun6 disabled:   egress profile policy off",
        "tun7 correct, for convergence",
        "expected with enforce: tun1-6 fail; with monitor: tun1,3,4,5 deliver and count,",
        "tun2 and tun6 still fail because no active profile applies",
    ])
    p4 = profile("corr", 101, "2.2.2.2 2.2.2.3 2.2.2.4", policy)
    p4 += profile("epoch", 105, "2.2.2.2 2.2.2.4", policy, epoch=1)
    p4 += profile("unres", 106, "2.2.2.2 2.2.2.9", policy)
    p4 += profile("alg", 107, "2.2.2.3 2.2.2.4", policy, alg="crc4ever-crc32c")
    p4 += profile("off", 108, "2.2.2.3 2.2.2.4", "off")
    p1 = profile("corr", 101) + profile("unknown", 300) + profile("epoch", 105, epoch=2) + profile("unres", 106)
    p1 += profile("alg", 107, alg="crc4ever-crc32c-rb") + profile("off", 108)
    tun1, tun4 = "", ""
    for (n, dom, prf) in [(1, "2.2.2.2 2.2.2.3", None), (2, "2.2.2.3", "unknown"), (3, "2.2.2.2", "epoch"),
                          (4, "2.2.2.2", "unres"), (5, "2.2.2.3", "alg"), (6, "2.2.2.3", "off"), (7, "2.2.2.2 2.2.2.3", "corr")]:
        a, b = pair(n, dom, "2.2.2.2", prf, None)
        tun1 += a
        tun4 += b
    algs = "crc4ever-crc32c crc4ever-crc32c-rb"
    t.routers = router(1, algs=algs, extra=p1 + tun1) + router(2, algs=algs) + router(3, algs=algs) + router(4, algs=algs, extra=p4 + tun4)
    t.converge((1, 2, 3, 4))
    t.cmd("r1 tping 100 30 3.3.7.2 vrf v1")
    t.clear(("r4",))
    t.pcap("r4", ifname(4, 3))
    t.pcap("r4", ifname(4, 2))
    t.cmd("r1 tping 100 10 3.3.7.2 vrf v1")
    for (n, delivered) in [(1, mon), (2, False), (3, mon), (4, mon), (5, mon), (6, False)]:
        t.cmd("r1 tping %s 10 3.3.%d.2 vrf v1" % ("100" if delivered else "0", n))
    t.cmd("r1 tping 100 10 3.3.7.2 vrf v1")
    t.blank()
    t.show("r4")
    t.expect("r4 corr pass>0 missing>0 " + zero_prof("missing"))
    t.expect("r4 epoch pass=0 stale-epoch>0 " + zero_prof("stale-epoch"))
    t.expect("r4 unres pass=0 unresolved>0 " + zero_prof("unresolved"))
    t.expect("r4 alg pass=0 alg-mismatch>0 " + zero_prof("alg-mismatch"))
    t.expect("r4 off pass=0 disabled>0 " + zero_prof("disabled"))
    t.expect("r4 ethernet1 unknown-profile>0 transit=0 ttl-expired=0 malformed=0 unsupported=0")
    return t


def t08():
    t = Test("mpls-polkapot08", "polka proof of transit: legacy polka compatibility and a node without polka pot", [
        "r3 has polka but no polka pot; r1, r2 and r4 have polka pot",
        "tun1: pot through r2 and r3 to r4      -> r3 cannot handle 0x88b5 and drops it,",
        "      it is never forwarded as plain polka: r4 sees neither pass nor missing",
        "tun2: legacy r1-r3-r4, through r3          -> delivered",
        "tun3: legacy r1-r3-r2-r4, through pot-enabled r2 -> delivered",
        "tun4: legacy r1-r2-r4, the route that profile prot protects in enforce",
        "      -> refused as missing (downgrade protection)",
        "      profile aprot protects the same route in monitor and sorts first: the strictest",
        "      policy wins whatever the order, both count missing (ADR-0006 section 9)",
        "tun5: legacy to r3, an egress without polka pot -> delivered",
        "tun6: pot to r3, an egress without polka pot    -> dropped",
    ])
    p4 = profile("corr", 101, "2.2.2.2 2.2.2.3 2.2.2.4") + profile("prot", 110, "2.2.2.2 2.2.2.4")
    p4 += profile("aprot", 111, "2.2.2.2 2.2.2.4", "monitor")
    p1 = profile("corr", 101) + profile("r3", 109)
    tun1, tun4 = "", ""
    for (n, dom, prf) in [(1, "2.2.2.2 2.2.2.3", "corr"), (2, "2.2.2.3", None), (3, "2.2.2.3 2.2.2.2", None), (4, "2.2.2.2", None)]:
        a, b = pair(n, dom, "2.2.2.2", prf, None)
        tun1 += a
        tun4 += b
    tun1 += tunnel(5, "2.2.2.3", "2.2.2.2", None, "3.3.5.1")
    tun1 += tunnel(6, "2.2.2.3", "2.2.2.2", "r3", "3.3.6.1")
    tun3 = tunnel(5, "2.2.2.1", "2.2.2.2", None, "3.3.5.2") + tunnel(6, "2.2.2.1", "2.2.2.2", None, "3.3.6.2")
    t.routers = router(1, extra=p1 + tun1) + router(2) + router(3, pot=False, extra=tun3) + router(4, extra=p4 + tun4)
    t.converge((1, 2, 3, 4))
    t.cmd("r1 tping 100 30 3.3.2.2 vrf v1")
    t.clear(("r2", "r3", "r4"))
    t.pcap("r3", ifname(3, 2))
    t.pcap("r4", ifname(4, 3))
    t.pcap("r4", ifname(4, 2))
    t.cmd("r1 tping 100 10 3.3.2.2 vrf v1")
    t.cmd("r1 tping 100 10 3.3.3.2 vrf v1")
    t.cmd("r1 tping 100 10 3.3.5.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.1.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.4.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.6.2 vrf v1")
    t.cmd("r1 tping 100 10 3.3.2.2 vrf v1")
    t.blank()
    for r in ("r2", "r3", "r4"):
        t.show(r)
    t.expect("r4 corr pass=0 " + zero_prof())
    t.expect("r4 prot pass=0 missing>0 " + zero_prof("missing"))
    t.expect("r4 aprot pass=0 missing>0 " + zero_prof("missing"))
    t.expect("r2 ethernet1 transit>0")
    t.expect("r4 ethernet1 transit=0 " + " ".join(ZERO_IFC))
    t.expect("r4 ethernet2 transit=0 " + " ".join(ZERO_IFC))
    return t


def t09():
    global LINKS
    t = Test("mpls-polkapot09", "polka proof of transit: a non-participating node is invisible", [
        "r1 - r2 - r5 - r3, where r5 only bridges ethernet frames between r2 and r3",
        "r5 has no polka: it forwards every frame unchanged and never updates the proof",
        "the egress profile expects r2 r3 and the proof checks out: crc4ever proves which",
        "polka nodes processed the packet, not which boxes or links carried it",
        "expected: ping succeeds, r3 profile passes, no failure is counted",
    ])
    old = LINKS
    LINKS = [(1, 2, 1), (2, 3, 2)]
    p3 = profile("corr", 101, "2.2.2.2 2.2.2.3")
    a = tunnel(1, "2.2.2.3", "2.2.2.2", "corr", "3.3.1.1")
    b = tunnel(1, "2.2.2.1", "2.2.2.2", None, "3.3.1.2")
    r3 = router(3, extra=p3 + b).replace("$2b$ $2a$", "$6b$ $6a$")
    r5 = "addrouter r5\nint eth1 eth 0000.0000.5555 $2b$ $2a$\nint eth2 eth 0000.0000.5555 $6a$ $6b$\n!\n"
    r5 += "bridge 1\n exit\nint eth1\n bridge-gr 1\n exit\nint eth2\n bridge-gr 1\n exit\n!\n\n"
    t.routers = router(1, extra=profile("corr", 101) + a) + router(2) + r5 + r3
    LINKS = old
    t.converge((1, 2, 3), links=[(1, 2, 1), (2, 3, 2)])
    t.cmd("r1 tping 100 30 3.3.1.2 vrf v1")
    t.clear(("r2", "r3"))
    t.pcap("r3", 1)
    t.cmd("r1 tping 100 10 3.3.1.2 vrf v1")
    t.cmd("r3 tping 100 10 3.3.1.1 vrf v1")
    t.blank()
    t.show("r2")
    t.show("r3")
    t.expect("r3 corr pass>0 " + zero_prof())
    t.expect("r2 ethernet1 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r3 ethernet1 transit=0 " + " ".join(ZERO_IFC))
    return t


def t10():
    global LINKS
    t = Test("mpls-polkapot10", "polka proof of transit: two different paths with the same routeid fail closed", [
        "a polka domain of 512 polynomials, so that two real paths share a routeid:",
        "nodes 2 14 1 and nodes 158 2 14 1 both give routeid 000000000000000000009337266ab55d",
        "(found with misc/pot/potref.py, confirmed by the java encoder)",
        "routers and polka indexes: r1=5 (headend), r2=2, r3=14, r4=1 (egress), r5=158",
        "r4 has profile pa (path r2 r3 r4) and profile pb (path r5 r2 r3 r4), both enforce;",
        "both are routeid-conflict: neither verifies, both still protect the routeid",
        "tun1: legacy on that route        -> dropped as missing, counted by pa and pb",
        "tun2: pot with profile pa         -> dropped as unresolved, never forwarded plain",
        "tun3: legacy r1-r2-r4, unrelated  -> delivered",
        "expected before the fix: tun1 delivered, because a conflicting profile did not protect",
    ])
    old = LINKS
    LINKS = [(1, 2, 1), (2, 3, 2), (3, 4, 3), (2, 5, 4), (2, 4, 5)]
    ix = {1: 5, 2: 2, 3: 14, 4: 1, 5: 158}
    p4 = profile("pa", 101, "2.2.2.2 2.2.2.3 2.2.2.4") + profile("pb", 102, "2.2.2.5 2.2.2.2 2.2.2.3 2.2.2.4")
    p1 = profile("pa", 101)
    tun1, tun4 = "", ""
    for (n, dom, prf) in [(1, "2.2.2.2 2.2.2.3", None), (2, "2.2.2.2 2.2.2.3", "pa"), (3, "2.2.2.2", None)]:
        a, b = pair(n, dom, "2.2.2.2", prf, None)
        tun1 += a
        tun4 += b
    t.routers = router(1, idx=ix[1], maxi=512, extra=p1 + tun1) + router(2, idx=ix[2], maxi=512) + router(3, idx=ix[3], maxi=512)
    t.routers += router(4, idx=ix[4], maxi=512, extra=p4 + tun4) + router(5, idx=ix[5], maxi=512)
    t.converge((1, 2, 3, 4, 5))
    LINKS = old
    t.cmd("r1 tping 100 30 3.3.3.2 vrf v1")
    t.clear(("r4",))
    t.pcap("r4", 1)
    t.cmd("r1 tping 100 10 3.3.3.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.1.2 vrf v1")
    t.cmd("r1 tping 0 10 3.3.2.2 vrf v1")
    t.cmd("r1 tping 100 10 3.3.3.2 vrf v1")
    t.cmd("r4 send show polka pot profiles")
    t.cmd("r4 sync")
    t.blank()
    t.show("r4")
    t.expect("r4 pa pass=0 missing>0 unresolved>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 disabled=0")
    t.expect("r4 pb pass=0 missing>0 unresolved=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 disabled=0")
    return t


SRB4, SRB6 = 16000, 17000


def mpls_frame(dst_mac, src_mac, labels, inner):
    """ethernet, an mpls label stack (ttl 64, bottom of stack on the last), then the packet"""
    s = bytes.fromhex(dst_mac) + bytes.fromhex(src_mac) + bytes.fromhex("8847")
    for i, lab in enumerate(labels):
        word = (lab << 12) | ((1 if i == len(labels) - 1 else 0) << 8) | 64
        s += word.to_bytes(4, "big")
    return s + inner


def icmp_to(src, dst):
    """an ipv4 icmp echo request with valid checksums"""
    icmp = bytes([8, 0, 0, 0, 0x11, 0x11, 0, 1]) + b"adr-0008 phase 1"
    icmp = icmp[:2] + csum(icmp).to_bytes(2, "big") + icmp[4:]
    ip = bytes([0x45, 0]) + (20 + len(icmp)).to_bytes(2, "big") + bytes([0x11, 0x11, 0, 0, 64, 1, 0, 0])
    ip += bytes(int(x) for x in src.split(".")) + bytes(int(x) for x in dst.split("."))
    ip = ip[:10] + csum(ip).to_bytes(2, "big") + ip[12:]
    return ip + icmp


R2ROUTE94 = "ipv4 route v1 9.9.9.4 255.255.255.255 3.3.1.2"


def steer_topology(t, r2extra="", links=None, metric=None, extras=None, warm=True, r3loops=""):
    """the chain of mpls-polkapot11 to 15: r2 a java pot headend, tun1 to r4 through r3, profile
    corr; r2 routes 9.9.9.4, 9999::4 (advertised loopbacks of r4) and 8.8.8.4 (not advertised)
    into tun1; fixed segment routing labels; adjacency sid index 7 on r2-r3; then the warm up.
    links replaces the chain, metric gives per router {peer: metric}, extras per router text"""
    global LINKS
    old = LINKS
    LINKS = links or [(1, 2, 1), (2, 3, 2), (3, 4, 3)]
    metric = metric or {}
    extras = extras or {}
    p2 = profile("corr", 101)
    p4 = profile("corr", 101, "2.2.2.3 2.2.2.4")
    a = tunnel(1, "2.2.2.4", "2.2.2.3", "corr", "3.3.1.1", "3301::1")
    b = tunnel(1, "2.2.2.2", "2.2.2.3", None, "3.3.1.2", "3301::2")
    r2routes = (R2ROUTE94 + "\nipv4 route v1 8.8.8.4 255.255.255.255 3.3.1.2\n"
                "ipv6 route v1 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 3301::2\n")
    r4loops = ("int lo1\n vrf for v1\n ipv4 addr 9.9.9.4 255.255.255.255\n ipv6 addr 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n exit\n"
               "int lo2 noadvert\n vrf for v1\n ipv4 addr 8.8.8.4 255.255.255.255\n exit\n")
    sb = (SRB4, SRB6)
    nodes = sorted(set([x for (u, v, l) in LINKS for x in (u, v)]))
    t.routers = ""
    for k in nodes:
        ex = extras.get(k, "")
        if k == 1:
            t.routers += router(1, srbase=sb, metric=metric.get(1), extra="ipv4 route v1 8.8.8.4 255.255.255.255 1.1.12.2\n" + ex)
        elif k == 2:
            t.routers += router(2, srbase=sb, metric=metric.get(2), adj={3: 7}, extra=r2extra + p2 + a + r2routes + ex)
        elif k == 4:
            t.routers += router(4, srbase=sb, metric=metric.get(4), loops=r4loops, extra=p4 + b + ex)
        elif k == 3:
            t.routers += router(3, srbase=sb, metric=metric.get(3), loops=r3loops, extra=ex)
        else:
            t.routers += router(k, srbase=sb, metric=metric.get(k), extra=ex)
    t.converge(tuple(nodes), v6=True)
    LINKS = old
    if not warm:
        return
    t.cmd("r1 tping 100 30 9.9.9.4 vrf v1 sou lo0")
    t.cmd("r1 tping 100 30 9999::4 vrf v1 sou lo0")
    t.cmd("r2 tping 100 30 3.3.1.2 vrf v1")
    t.cmd("r2 tping 100 30 3301::2 vrf v1")
    t.cmd("r1 tping 100 30 8.8.8.4 vrf v1 sou lo0")
    t.cmd("r1 tping 100 30 2.2.2.4 vrf v1 sou lo0")


def t12():
    lab4, lab6 = SRB4 + 4, SRB6 + 4
    t = Test("mpls-polkapot12", "polka proof of transit: label steering disabled in the vrf of a java pot headend (ADR-0008)", [
        "ADR-0008 section 2: the per-vrf opt-out, polka pot label-steering disable",
        "the chain of mpls-polkapot11, with steering disabled in v1 of r2: nothing is steered, the",
        "labelled traffic to the protected prefixes crosses as mpls without proof of transit (the",
        "documented impact of the opt-out), and show polka pot install lists the exposed prefixes",
        "measured, counters cleared first:",
        " 1 r1 pings 9.9.9.4 and 9999::4 with r4's node sid: delivered as mpls, r4 verifies nothing",
        " 2 control: r1 pings 8.8.8.4, routed by ip to r2: pot, r4 passes",
        "the captures are checked by misc/pot/mplscheck.py:"] + [
        "mplscheck ../binTmp/mpls-polkapot12-%s %s" % c for c in (
            ("r3-eth1.pcap", "labels=%d dst=9.9.9.4 min=5" % lab4),
            ("r3-eth1.pcap", "labels=%d dst=9999::4 min=5" % lab6),
            ("r3-eth1.pcap", "type=88b5 min=5 max=5"))])
    steer_topology(t, "vrf def v1\n polka pot label-steering disable\n exit\n")
    t.clear(("r2", "r3", "r4"))
    t.pcap("r3", 1)
    t.cmd("r1 tping 100 10 9.9.9.4 vrf v1 sou lo0")
    t.cmd("r1 tping 100 10 9999::4 vrf v1 sou lo0")
    t.cmd("sleep 1000")
    t.show("r4", "r4@labelled")
    t.cmd("r1 tping 100 10 8.8.8.4 vrf v1 sou lo0")
    t.show_install("r2", "r2@install")
    t.blank()
    t.show("r4")
    t.expect("r4@labelled corr pass=0 " + zero_prof())
    t.expect("r4 corr pass>0 " + zero_prof())
    t.expect("r2@install !%d" % lab4)
    t.expect("r2@install !%d" % lab6)
    t.expect("r2@install v1:4 exposed-prefixes=9.9.9.4/32")
    t.expect("r2@install v1:6 exposed-prefixes=9999::4/128")
    return t


def t13():
    lab4, lab6 = SRB4 + 4, SRB6 + 4
    t = Test("mpls-polkapot13", "polka proof of transit: label steering follows route and profile changes (ADR-0008)", [
        "ADR-0008 requirement 6: steering during route changes and pot profile removal and install",
        "the chain of mpls-polkapot11; r1 pings 9.9.9.4 with r4's node sid at each step, and the",
        "steer section of show polka pot install on r2 is recorded after each change:",
        " 1 steady: %d and %d steered, the ping is pot (r4 passes)" % (lab4, lab6),
        " 2 r2 removes its route of 9.9.9.4 into tun1: 9.9.9.4 is no longer protected, %d goes" % lab4,
        "   back to its swap and the ping crosses as mpls (r4 verifies nothing); %d stays" % lab6,
        " 3 r2 adds the route again: %d steered again, the ping is pot" % lab4,
        " 4 r2 removes the pot profile from tun1: no pot route left, nothing steered",
        " 5 r2 sets the profile again: both steered again, the ping is pot",
        " 6 the owner changes: r4 shuts lo1 and r3 brings up its own lo1 with 9.9.9.4 and 9999::4;",
        "   r3's node sids %d and %d are steered instead of r4's, the ping (now labelled with" % (SRB4 + 3, SRB6 + 3),
        "   r3's sid) is pot to r4, which hands it to r3",
        " 7 back to r4: r4's sids steered again, r3's not",
        "a step's packets are counted as the growth of r4's pass since the previous snapshot;",
        "show mpls forwarding of r2 after each step: the steered labels carry pot-steer, and",
        "without the route or the profile they are back to their original action (swap to r3)"])
    r3loops = ("int lo1\n vrf for v1\n ipv4 addr 9.9.9.4 255.255.255.255\n ipv6 addr 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n"
               " shutdown\n exit\n")
    steer_topology(t, r3loops=r3loops)
    t.clear(("r2", "r3", "r4"))
    steps = []

    def step(name, conf, where="r2"):
        if conf:
            for (r, cl) in conf if where is None else ((where, conf),):
                t.cmd("%s send conf t" % r)
                for c in cl:
                    t.cmd("%s send %s" % (r, c))
                t.cmd("%s send end" % r)
            t.cmd("sleep %d" % (3000 if where else 10000))
        t.outputs.append("r2@" + name)
        t.cmds.append("r2 output show polka pot install | exclude %s" % name)
        t.cmd("r1 tping 100 10 9.9.9.4 vrf v1 sou lo0")
        t.cmd("sleep 1000")
        t.outputs.append("r4@" + name)
        t.cmds.append("r4 output show polka pot counters | exclude %s" % name)
        t.show_cmd("r2", "mpls forwarding | exclude %s" % name, "r2@mpls-" + name)
        steps.append(name)

    step("steady", None)
    step("routedel", ["no " + R2ROUTE94])
    step("routeadd", [R2ROUTE94])
    step("profdel", ["interface tun1", "no tunnel pot-profile corr", "exit"])
    step("profadd", ["interface tun1", "tunnel pot-profile corr", "exit"])
    step("ownermove", [("r4", ["interface loopback1", "shutdown", "exit"]), ("r3", ["interface loopback1", "no shutdown", "exit"])], None)
    step("ownerback", [("r3", ["interface loopback1", "shutdown", "exit"]), ("r4", ["interface loopback1", "no shutdown", "exit"])], None)
    t.blank()
    t.expect("r4@steady corr pass>0 " + zero_prof())
    t.expect("r2@steady %d vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java" % lab4)
    t.expect("r2@steady %d vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java" % lab6)
    t.expect("r4@routedel corr d@steady:pass=0 " + zero_prof())
    t.expect("r2@routedel !%d" % lab4)
    t.expect("r2@routedel %d vrf=v1 afi=6 prefixes=9999::4/128" % lab6)
    t.expect("r4@routeadd corr d@routedel:pass>0 " + zero_prof())
    t.expect("r2@routeadd %d vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java" % lab4)
    t.expect("r2@profdel !%d" % lab4)
    t.expect("r2@profdel !%d" % lab6)
    t.expect("r4@profadd corr d@profdel:pass>0 " + zero_prof())
    t.expect("r2@profadd %d vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java" % lab4)
    t.expect("r2@profadd %d vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java" % lab6)
    t.expect("r4@ownermove corr d@profadd:pass>0 " + zero_prof())
    t.expect("r2@ownermove %d vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=%d dataplanes=java" % (SRB4 + 3, SRB4 + 3))
    t.expect("r2@ownermove %d vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:23::3 out-label=%d dataplanes=java" % (SRB6 + 3, SRB6 + 3))
    t.expect("r2@ownermove !%d" % lab4)
    t.expect("r2@ownermove !%d" % lab6)
    t.expect("r4@ownerback corr d@ownermove:pass>0 " + zero_prof())
    t.expect("r2@ownerback %d vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java" % lab4)
    t.expect("r2@ownerback %d vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java" % lab6)
    t.expect("r2@ownerback !%d" % (SRB4 + 3))
    t.expect("r2@ownerback !%d" % (SRB6 + 3))
    for (st, l4, l6) in (("steady", "pot-steer", "pot-steer"), ("routedel", "", "pot-steer"), ("routeadd", "pot-steer", "pot-steer"),
                         ("profdel", "", ""), ("profadd", "pot-steer", "pot-steer")):
        t.expect("r2@mpls-%s %d vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=%d targets=%s" % (st, lab4, lab4, l4))
        t.expect("r2@mpls-%s %d vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=%d targets=%s" % (st, lab6, lab6, l6))
    return t


def t14():
    lab4, lab6 = SRB4 + 4, SRB6 + 4
    t = Test("mpls-polkapot14", "polka proof of transit: label steering through a topology reconvergence (ADR-0008)", [
        "ADR-0008 requirement 6: steering while the igp reconverges",
        "the chain of mpls-polkapot11 plus r5: r2 - r5 - r4 is the igp's shortest path to r4 (the",
        "r2 - r3 link costs 20), tun1 still goes r2 - r3 - r4 (domain-name); so r4's node sid is a",
        "swap to r5 at r2, and steered",
        " 1 steady: %d steered, previous action swap to r5; labelled pings to 9.9.9.4 and" % lab4,
        "   9999::4 are pot, a labelled ping to 2.2.2.4 (not protected) is delivered",
        " 2 r2 shuts its link to r5: the igp reconverges through r3; %d stays steered, its" % lab4,
        "   previous action follows (swap to r3); the pings are pot again, 2.2.2.4 delivered",
        " 3 r2 brings the link back: swap to r5 again, steered, pot",
        "no protected labelled frame leaves r2 towards r3 or r5 (mplscheck), each unprotected echo",
        "crosses once (no forwarding loop)"] + [
        "mplscheck ../binTmp/mpls-polkapot14-%s %s" % c for c in (
            ("r3-eth1.pcap", "labels=%d dst=9.9.9.4 min=0 max=0" % lab4),
            ("r3-eth1.pcap", "labels=%d dst=9999::4 min=0 max=0" % lab6),
            ("r5-eth1.pcap", "labels=%d dst=9.9.9.4 min=0 max=0" % lab4),
            ("r5-eth1.pcap", "labels=%d dst=9999::4 min=0 max=0" % lab6),
            ("r5-eth1.pcap", "labels=%d dst=2.2.2.4 min=10 max=10" % lab4),
            ("r3-eth1.pcap", "labels=%d dst=2.2.2.4 min=5 max=5" % lab4),
            ("r3-eth1.pcap", "type=88b5 min=30"))])
    links = [(1, 2, 1), (2, 3, 2), (3, 4, 3), (2, 5, 4), (5, 4, 5)]
    steer_topology(t, links=links, metric={2: {3: 20}, 3: {2: 20}})
    t.clear(("r2", "r3", "r4"))
    t.pcap("r3", 1)
    t.pcap("r5", 1)

    def step(name, conf, hop4, hop6, wait=10000):
        if conf:
            t.cmd("r2 send conf t")
            for c in conf:
                t.cmd("r2 send " + c)
            t.cmd("r2 send end")
            t.cmd("sleep %d" % wait)
        t.show_install("r2", "r2@" + name) if name == "steady" else t.show_cmd("r2", "polka pot install | exclude %s" % name, "r2@" + name)
        for d in ("9.9.9.4", "9999::4", "2.2.2.4"):
            t.cmd("r1 tping 100 10 %s vrf v1 sou lo0" % d)
        t.cmd("sleep 1000")
        t.show_cmd("r4", "polka pot counters | exclude %s" % name, "r4@" + name)
        t.show_cmd("r2", "mpls forwarding | exclude %s" % name, "r2@mpls-" + name)
        t.show_cmd("r2", "ipv6 route v1 | exclude %s" % name, "r2@rib6-" + name)
        t.expect("r2@%s %d vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=%s out-label=%d dataplanes=java" % (name, lab4, hop4, lab4))
        t.expect("r2@%s %d vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=%s out-label=%d dataplanes=java" % (name, lab6, hop6, lab6))

    step("steady", None, "1.1.25.5", "1234:25::5")
    step("linkdown", ["interface ethernet3", "shutdown", "exit"], "1.1.23.3", "1234:23::3")
    # after no shutdown lsrp must exchange hellos (5 s), sync and run the spf before the
    # route moves back to r5: 30 s, two lsrp dead intervals, as the tester cannot wait for
    # a show output (#98); a shutdown is seen at once
    step("linkup", ["interface ethernet3", "no shutdown", "exit"], "1.1.25.5", "1234:25::5", 30000)
    t.blank()
    t.show("r4")
    t.expect("r4@steady corr pass>0 " + zero_prof())
    t.expect("r4@linkdown corr d@steady:pass>0 " + zero_prof())
    t.expect("r4@linkup corr d@linkdown:pass>0 " + zero_prof())
    t.expect("r4 corr d@linkup:pass=0 " + zero_prof())
    return t


V2 = 18000


def v2_router(k, peers, loops="", extra=""):
    """vrf v2 on router k: lo20 2.2.20.k, sub-interfaces .22 of the links to peers, lsrp4 2
    with segment routing base %d, polka and pot on them""" % V2
    s = "vrf def v2\n rd 1:2\n exit\n"
    s += "int lo20\n vrf for v2\n ipv4 addr 2.2.20.%d 255.255.255.255\n exit\n" % k
    s += loops
    adv = " justadvert lo20\n"
    for ln in loops.splitlines():
        if ln.startswith("int lo"):
            adv += " justadvert %s\n" % ln.split()[1]
    subs = []
    for (n, l, p, f) in ifaces(k):
        if p in peers:
            subs.append("ethernet%d.22" % n)
    adv += "".join(" justadvert %s\n" % x for x in subs)
    s += "".join("int %s\n exit\n" % x for x in subs)
    s += "router lsrp4 2\n vrf v2\n router 4.4.20.%d\n segrout 10 %d base %d\n%s exit\n" % (k, k, V2, adv)
    for (n, l, p, f) in ifaces(k):
        if p not in peers:
            continue
        s += "int ethernet%d.22\n vrf for v2\n ipv4 addr 1.2.%s.%d 255.255.255.0\n" % (n, net(k, p), k)
        s += " mpls enable\n polka enable %d 65536 10\n polka pot crc4ever-crc32c\n router lsrp4 2 ena\n exit\n" % k
    return s + extra


def t15():
    lab4, v2lab = SRB4 + 4, V2 + 4
    t = Test("mpls-polkapot15", "polka proof of transit: label steering with two vrfs, no leak between them (ADR-0008)", [
        "ADR-0008 requirements 5 and 6: several vrfs, and no traffic leaks from one to another",
        "the chain of mpls-polkapot11 in v1; v2 on vlan sub-interfaces of the same links, its own",
        "lsrp4 with segment routing base %d, its own pot tunnel tun2 r2 - r3 - r4 and profile" % V2,
        "corr2; r4 owns 9.9.9.4 in both vrfs and 7.7.7.4 in v2; r2 protects 9.9.9.4 in v1 only",
        "and 7.7.7.4 in v2 only",
        "steered at r2: %d in v1 (9.9.9.4) and %d in v2 (7.7.7.4), each for its own vrf;" % (lab4, v2lab),
        "measured, counters snapshotted after each:",
        " 1 v1: labelled ping to 9.9.9.4: corr passes, corr2 nothing",
        " 2 v2: labelled ping to 7.7.7.4: corr2 passes, corr nothing",
        " 3 v2: labelled ping to 9.9.9.4 (not protected in v2): %d is popped and looked up in" % v2lab,
        "   v2, delivered to v2's 9.9.9.4 as mpls; neither profile counts it, so it never",
        "   entered v1's tunnel"])
    peers = {1: (2,), 2: (1, 3), 3: (2, 4), 4: (3,)}
    p22 = ("pot-profile corr2\n id 102\n vrf v2\n exit\n"
           "interface tun2\n tunnel vrf v2\n tunnel source loopback20\n tunnel destination 2.2.20.4\n"
           " tunnel domain-name 2.2.20.3\n tunnel mode polka\n tunnel pot-profile corr2\n vrf forwarding v2\n"
           " ipv4 address 3.3.2.1 255.255.255.252\n exit\n"
           "ipv4 route v2 7.7.7.4 255.255.255.255 3.3.2.2\n")
    p42 = ("pot-profile corr2\n id 102\n vrf v2\n path 2.2.20.3 2.2.20.4\n exit\n"
           "interface tun2\n tunnel vrf v2\n tunnel source loopback20\n tunnel destination 2.2.20.2\n"
           " tunnel domain-name 2.2.20.3\n tunnel mode polka\n vrf forwarding v2\n"
           " ipv4 address 3.3.2.2 255.255.255.252\n exit\n")
    r4l = ("int lo21\n vrf for v2\n ipv4 addr 9.9.9.4 255.255.255.255\n exit\n"
           "int lo22\n vrf for v2\n ipv4 addr 7.7.7.4 255.255.255.255\n exit\n")
    LINKS_CHAIN = [(1, 2, 1), (2, 3, 2), (3, 4, 3)]
    global LINKS
    old = LINKS
    LINKS = LINKS_CHAIN
    extras = {1: v2_router(1, peers[1]), 2: v2_router(2, peers[2], extra=p22),
              3: v2_router(3, peers[3]), 4: v2_router(4, peers[4], loops=r4l, extra=p42)}
    LINKS = old
    steer_topology(t, extras=extras)
    for k in (1, 3, 4):
        t.cmd("r%d tping 100 60 2.2.20.2 vrf v2 sou lo20" % k)
    t.cmd("r2 tping 100 30 3.3.2.2 vrf v2")
    for d in ("9.9.9.4", "7.7.7.4"):
        t.cmd("r1 tping 100 30 %s vrf v2 sou lo20" % d)
    t.clear(("r2", "r3", "r4"))
    t.show_install("r2", "r2@install")
    t.show("r4", "r4@start")
    t.cmd("r1 tping 100 10 9.9.9.4 vrf v1 sou lo0")
    t.cmd("sleep 1000")
    t.show_cmd("r4", "polka pot counters | exclude v1", "r4@v1")
    t.cmd("r1 tping 100 10 7.7.7.4 vrf v2 sou lo20")
    t.cmd("sleep 1000")
    t.show_cmd("r4", "polka pot counters | exclude v2", "r4@v2")
    t.cmd("r1 tping 100 10 9.9.9.4 vrf v2 sou lo20")
    t.cmd("sleep 1000")
    t.blank()
    t.show("r4")
    t.expect("r2@install %d vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=%d dataplanes=java" % (lab4, lab4))
    t.expect("r2@install %d vrf=v2 afi=4 prefixes=7.7.7.4/32 previous=swap next-hop=1.2.23.3 out-label=%d dataplanes=java" % (v2lab, v2lab))
    t.expect("r4@start corr pass=0 " + zero_prof())
    t.expect("r4@start corr2 pass=0 " + zero_prof())
    t.expect("r4@v1 corr pass>0 " + zero_prof())
    t.expect("r4@v1 corr2 pass=0 " + zero_prof())
    t.expect("r4@v2 corr d@v1:pass=0 " + zero_prof())
    t.expect("r4@v2 corr2 pass>0 " + zero_prof())
    t.expect("r4 corr d@v2:pass=0 " + zero_prof())
    t.expect("r4 corr2 d@v2:pass=0 " + zero_prof())
    return t


def t11():
    lab4, lab6 = SRB4 + 4, SRB6 + 4
    t = Test("mpls-polkapot11", "polka proof of transit: labelled traffic steered into a java pot headend (ADR-0008)", [
        "ADR-0008: r2 steers the labels that cover a protected prefix into its pot route",
        "phase 1 asserted the bypass here; phase 2 inverts it (its evidence stays in",
        "docs/research/pot/evidence/adr-0008-phase1/)",
        "r1 - r2 - r3 - r4; r2 is a java pot headend: tun1 to r4 through r3, profile corr, both",
        "families inside; r2 routes 9.9.9.4, 9999::4 and 8.8.8.4 (loopbacks of r4) into tun1",
        "segment routing labels are fixed: ipv4 base %d, ipv6 base %d, plus the node index;" % (SRB4, SRB6),
        "the r2-r3 link has adjacency sid index 7",
        "9.9.9.4 and 9999::4 are advertised by the igp: r1 reaches them with r4's node sid, which",
        "r2 now terminates (pop, ip lookup in v1), so they enter tun1",
        "8.8.8.4 is not advertised: r1 has a static route to r2, so r2 routes it by ip into tun1",
        "measured, in this order, counters cleared first:",
        " 1 r1 pings 9.9.9.4 and 9999::4 with r4's node sid: pot, r4 passes, r3 counts transit",
        " 2 r1 injects towards r2 two icmp echoes to 9.9.9.4 with a label stack:",
        "   [node sid r3, node sid r4]: r3's sid is not steered, it crosses as mpls (a remaining",
        "   bypass, security model); [adjacency sid r2-r3, node sid r4]: r2 pops its adjacency",
        "   sid, steers r4's node sid below it, pot: r4 passes exactly one more",
        " 3 r1 pings 2.2.2.4 (r4's loopback, not protected) with r4's node sid: r2 pops it, the",
        "   igp route pushes it again, it stays mpls and is delivered, r4 verifies nothing more;",
        "   each echo crosses r3 and reaches r4 exactly once (no forwarding loop)",
        " 4 control: r1 pings 8.8.8.4: pot, r4 passes",
        "show polka pot install of r2: %d and %d steered, the adjacency sid and r3's sid not" % (lab4, lab6),
        "the captures are checked by misc/pot/mplscheck.py, one line per expectation:"] + [
        "mplscheck ../binTmp/mpls-polkapot11-%s %s" % c for c in (
            ("r3-eth1.pcap", "labels=%d dst=9.9.9.4 min=0 max=0" % lab4),
            ("r3-eth1.pcap", "labels=%d dst=9999::4 min=0 max=0" % lab6),
            ("r3-eth1.pcap", "labels=%d,%d dst=9.9.9.4 icmp=echo:0x1111 min=1 max=1" % (SRB4 + 3, lab4)),
            ("r3-eth1.pcap", "labels=%d dst=2.2.2.4 min=5 max=5" % lab4),
            ("r3-eth1.pcap", "type=88b5 min=16"),
            ("r4-eth1.pcap", "labels=%d dst=9.9.9.4 icmp=echo:0x1111 min=1 max=1" % lab4),
            ("r4-eth1.pcap", "src=9.9.9.4 dst=2.2.2.1 icmp=reply:0x1111 min=2 max=2"),
            ("r4-eth1.pcap", "labels=%d dst=2.2.2.4 min=5 max=5" % lab4),
            ("r4-eth1.pcap", "type=88b5 min=16"))])
    steer_topology(t)
    t.clear(("r2", "r3", "r4"))
    t.pcap("r3", 1)
    t.pcap("r4", 1)
    t.cmd("r1 tping 100 10 9.9.9.4 vrf v1 sou lo0")
    t.cmd("r1 tping 100 10 9999::4 vrf v1 sou lo0")
    t.cmd("sleep 1000")
    t.show("r3", "r3@labelled")
    t.show("r4", "r4@labelled")
    inner = icmp_to("2.2.2.1", "9.9.9.4")
    for labels in ((SRB4 + 3, lab4), (SRB4 + 7, lab4)):
        fr = mpls_frame("000000002222", "000000001111", labels, inner)
        t.cmd("r1 send packet inject ethernet1 " + " ".join("%02x" % x for x in fr))
        t.cmd("r1 sync")
    t.cmd("sleep 2000")
    t.outputs.append("r4@stack")
    t.cmds.append("r4 output show polka pot counters | include r")
    t.cmd("r1 tping 100 10 2.2.2.4 vrf v1 sou lo0")
    t.cmd("sleep 1000")
    t.outputs.append("r4@unprotected")
    t.cmds.append("r4 output show polka pot counters | include c")
    t.cmd("r1 tping 100 10 8.8.8.4 vrf v1 sou lo0")
    t.show_install("r2", "r2@install")
    t.blank()
    t.show("r3")
    t.show("r4")
    t.expect("r4@labelled corr pass>0 " + zero_prof())
    t.expect("r3@labelled ethernet1 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r4@stack corr d@labelled:pass=1 " + zero_prof())
    t.expect("r4@unprotected corr d@stack:pass=0 " + zero_prof())
    t.expect("r4 corr d@unprotected:pass>0 " + zero_prof())
    t.expect("r3 ethernet1 transit>0 " + " ".join(ZERO_IFC))
    t.expect("r2@install %d vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=%d dataplanes=java" % (lab4, lab4))
    t.expect("r2@install %d vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:23::3 out-label=%d dataplanes=java" % (lab6, lab6))
    for lab in (SRB4 + 3, SRB4 + 7, SRB6 + 3, SRB6 + 7, SRB4 + 1, SRB6 + 1):
        t.expect("r2@install !%d" % lab)
    return t


def main():
    out = sys.argv[1]
    tests = [t01(), t_route("mpls-polkapot02", "enforce"), t_route("mpls-polkapot03", "monitor"), t04(), t05(),
             t_policy("mpls-polkapot06", "enforce"), t_policy("mpls-polkapot07", "monitor"), t08(), t09(), t10(), t11(), t12(), t13(), t14(), t15()]
    for t in tests:
        with open(os.path.join(out, t.name + ".tst"), "w") as f:
            f.write(t.text())
        print(t.name)


main()
