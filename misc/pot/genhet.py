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

run with every profile at once, as root (p4xsk and p4xdp load xdp programs):
  sudo env "PATH=$PATH" ../misc/pot/netns-tester.sh java -jar rtr.jar test tester p4lang-polkahet
      other p4lang-pcap.ini other p4lang-dpdk.ini other p4lang-xsk.ini other p4lang-xdp.ini retry 3
a run without one of the images reports the tests as not applicable.

polkahet01: java headend r1, transit pcap dpdk xsk xdp, java egress r10
polkahet02: pcap headend (potroute), transit dpdk xsk, xdp egress (potprof)
polkahet03: xdp headend, transit xsk dpdk (reverse direction), pcap egress
"""
import os
import sys

# (node id, java router, dataplane router or None, backend)
NODES = [(1, "r1", None, None), (2, "r2", "r3", "pcap"), (3, "r4", "r5", "dpdk"),
         (4, "r6", "r7", "xsk"), (5, "r8", "r9", "xdp"), (6, "r10", None, None)]


def lo(k, n, v6=False):
    return ("4321::%d%02d" % (n, k)) if v6 else ("2.2.2.%d%02d" % (n, k))


def lsrp(k, extra):
    s = ""
    for (afi, rid) in (("4", "4.4.4.%d" % k), ("6", "6.6.6.%d" % k)):
        s += "router lsrp%s 1\n vrf v1\n router %s\n segrout 10 %d\n justadvert lo0\n justadvert lo1\n%s exit\n" % (afi, rid, k, extra)
    return s


def loops(k):
    s = ""
    for n in (1, 2):
        s += "int lo%d\n vrf for v1\n ipv4 addr %s 255.255.255.255\n ipv6 addr %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n exit\n" % (n - 1, lo(k, n), lo(k, n, True))
    return s


def dataif(name, k, link, left):
    """a data interface of polka node k on chain link 'link' (between nodes link and link+1)"""
    h = 2 if left else 1
    return ("int %s\n vrf for v1\n ipv4 addr 1.1.%d.%d 255.255.255.0\n ipv6 addr 1234:%d::%d ffff:ffff::\n ipv6 ena\n mpls enable\n"
            " polka enable %d 65536 10\n polka pot crc4ever-crc32c\n router lsrp4 1 ena\n router lsrp6 1 ena\n exit\n") % (name, link, h, link, h, k)


def profile(name, pid, path=None):
    s = "pot-profile %s\n id %d\n" % (name, pid)
    if path is not None:
        s += " vrf v1\n path %s\n" % " ".join(path)
    return s + " exit\n"


def tunnel(num, dst, domain, prof, v6, host):
    """polka tunnel; the forward and the backward tunnel share 1.1.11.0/24 or 1234:12::/32"""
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
        s += " ipv4 addr 1.1.11.%d 255.255.255.0\n" % host
    return s + " exit\n"


class Plan:
    """the proof of transit part of one test: what each java router gets in addition"""

    def __init__(self):
        self.extra = {}
        self.ports = {}

    def add(self, r, s):
        self.extra[r] = self.extra.get(r, "") + s


def ids(k):
    return [lo(n, 1) for n in k], [lo(n, 1, True) for n in k]


def pot_path(plan, head, tail, base, hops, first, last):
    """pot tunnels from java router 'head' (polka node hops[0]) to 'tail' (node hops[-1]) with
    profile ids base and base + 1 (h4/h6 at the headend, e4/e6 at the egress), plain polka
    tunnels back; the traffic between the loopbacks lo1 of nodes 'first' and 'last' is routed
    into them both ways"""
    fwd4, fwd6 = ids(hops[1:])
    rev4, rev6 = ids(list(reversed(hops))[1:])
    plan.add(head, profile("h4", base) + profile("h6", base + 1))
    plan.add(head, tunnel(1, lo(hops[-1], 1), fwd4[:-1], "h4", False, 1) + tunnel(2, lo(hops[-1], 1, True), fwd6[:-1], "h6", True, 1))
    plan.add(tail, profile("e4", base, fwd4) + profile("e6", base + 1, fwd6))
    plan.add(tail, tunnel(3, lo(hops[0], 1), rev4[:-1], None, False, 2) + tunnel(4, lo(hops[0], 1, True), rev6[:-1], None, True, 2))
    plan.ports[head] = ["tun1", "tun2"]
    plan.ports[tail] = ["tun3", "tun4"]
    far4, far6, near4, near6 = lo(last, 2), lo(last, 2, True), lo(first, 2), lo(first, 2, True)
    plan.add(head, "ipv4 route v1 %s 255.255.255.255 1.1.11.2\nipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::2\n" % (far4, far6))
    plan.add(tail, "ipv4 route v1 %s 255.255.255.255 1.1.11.1\nipv6 route v1 %s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::1\n" % (near4, near6))
    return far4, far6


def java_router(k, r, link, left, mac, plan):
    s = "addrouter %s\nint eth1 eth 0000.0000.%s $%d%s$ $%d%s$\n!\n" % (r, mac, link, "b" if left else "a", link, "a" if left else "b")
    s += "vrf def v1\n rd 1:1\n label-mode per-prefix\n exit\n"
    s += loops(k)
    s += lsrp(k, "")
    s += dataif("eth1", k, link, left)
    s += plan.extra.get(r, "")
    return s + "!\n\n"


def controller(k, r, d, be, mac, dmac, plan):
    m1 = 20 + 2 * k
    m2 = m1 + 1
    s = "addrouter %s\nint eth1 eth 0000.0000.%s $%da$ $%db$\nint eth2 eth 0000.0000.%s $%db$ $%da$\n!\n" % (r, mac, m1, m1, mac, m2, m2)
    s += "vrf def v1\n rd 1:1\n label-mode per-prefix\n exit\nvrf def v9\n rd 1:1\n exit\n"
    s += "int lo9\n vrf for v9\n ipv4 addr 10.10.10.227 255.255.255.255\n exit\n"
    s += "int eth1\n vrf for v9\n ipv4 addr 10.11.12.254 255.255.255.0\n exit\nint eth2\n exit\n"
    s += ("server dhcp4 eth1\n pool 10.11.12.1 10.11.12.99\n gateway 10.11.12.254\n netmask 255.255.255.0\n dns-server 10.10.10.227\n"
          " domain-name p4l\n static 0000.0000.%s 10.11.12.111\n interface eth1\n vrf v9\n exit\n") % dmac
    s += loops(k)
    s += lsrp(k, "")
    s += dataif("sdn1", k, k - 1, True)
    s += dataif("sdn2", k, k, False)
    s += plan.extra.get(r, "")
    s += "server p4lang p4\n interconnect eth2\n export-vrf v1\n export-port sdn1 1 10\n export-port sdn2 2 10\n"
    for t in plan.ports.get(r, []):
        s += " export-port %s dynamic\n" % t
    s += " vrf v9\n exit\n!\n\n"
    s += "addother %s controller %s v9 9080 - feature %s polka\n" % (d, r, be)
    s += "int eth1 eth 0000.0000.%s $%db$ $%da$\n" % (dmac, m1, m1)
    s += "int eth2 eth 0000.0000.%s $%da$ $%db$\n" % (dmac, m2, m2)
    s += "int eth3 eth 0000.0000.%s $%db$ $%da$\n" % (dmac, k - 1, k - 1)
    s += "int eth4 eth 0000.0000.%s $%da$ $%db$\n" % (dmac, k, k)
    return s + "!\n!\n\n"


def topology(plan):
    s = ""
    for (k, r, d, be) in NODES:
        mac = "%02d%02d" % (k, k)
        if d is None:
            left = k != 1
            link = k - 1 if left else k
            s += java_router(k, r, link, left, mac, plan)
        else:
            s += controller(k, r, d, be, mac, "%02d%02d" % (k + 10, k + 10), plan)
    return s


JAVA = [r for (k, r, d, be) in NODES]


def converge():
    s = ""
    for r in JAVA:
        for (k, r2, d, be) in NODES:
            for v6 in (False, True):
                s += "%s tping 100 10 %s vrf v1 sou lo0\n" % (r, lo(k, 1, v6))
        s += "\n"
    return s


def header(name, desc, comments):
    s = "description p4lang: %s\n\n" % desc
    for c in comments:
        s += "! %s\n" % c
    return s + "\n"


def measured(far, src, head, tail, pcap=None):
    # the tunnels first: a tping retries until it succeeds, so before the polka tunnels are up
    # end to end the traffic would pass on the plain igp route and never see proof of transit.
    # the far end of a tunnel answers only through the tunnel; then the potroutes get time to
    # be acknowledged, and a warm up runs before the counters are cleared
    s = "%s tping 100 10 1.1.11.2 vrf v1\n%s tping 100 10 1234:12::2 vrf v1\n" % (head, head)
    s += "%s tping 100 10 1.1.11.1 vrf v1\n%s tping 100 10 1234:12::1 vrf v1\nsleep 3000\n" % (tail, tail)
    for d in far:
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    s += "\n"
    for r in JAVA:
        s += "%s send clear polka pot counters\n" % r
    for r in JAVA:
        s += "%s sync\n" % r
    if pcap is not None:
        s += "%s pcap eth1 ../binTmp/%s\n%s sync\n" % pcap
    for d in far:
        s += "%s tping 100 10 %s vrf v1 sou lo1\n" % (src, d)
    for d in far:
        s += "%s tping 100 10 %s vrf v1 sou lo1 size 1468\n" % (src, d)
    return s + "sleep 3000\n"


def checks(name, outs, expects):
    s = ""
    for (r, cmd) in outs:
        s += "%s output show polka pot %s\n" % (r, cmd)
    s += "\noutput ../binTmp/%s.pot\npot-test %s\n" % (name, name)
    for e in expects:
        s += "pot-expect %s\n" % e
    cur = None
    for i, (r, cmd) in enumerate(outs):
        if r != cur:
            s += "pot-router %s\n" % r
            cur = r
        s += "<!>show:%d\n" % i
    return s + "!\n"


ZERO_EGR = "fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0"
ZERO_DPP = "fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 missing=0"
ZERO_PRT = "ttl-expired=0 malformed=0 unsupported=0"
ZERO_SRV = "fail=0 no-ack=0 stale=0 unknown=0 mismatch=0 invalid=0"


def transit_checks(r, port):
    """a dataplane transit node: its own counters move, its java counters stay at zero"""
    sdn = "sdn%d" % port
    return ["%s port:%d transit>0 %s" % (r, port, ZERO_PRT),
            "%s %s transit=0 %s unknown-profile=0" % (r, sdn, ZERO_PRT),
            "%s potport:%d:-:-:- state=installed" % (r, port),
            "%s p4 %s" % (r, ZERO_SRV)]


def het01():
    plan = Plan()
    hops = [1, 2, 3, 4, 5, 6]
    far4, far6 = pot_path(plan, "r1", "r10", 101, hops, 1, 6)
    name = "p4lang-polkahet01"
    s = header(name, "polka proof of transit across java, pcap, dpdk, xsk and xdp, java headend and egress", [
        "TC-HET (issue #51): one chain of six polka nodes, every one a different implementation",
        "r1 (java) - r3 (pcap) - r5 (dpdk) - r7 (xsk) - r9 (xdp) - r10 (java); r2, r4, r6, r8 control the dataplanes",
        "r1 encapsulates crc4ever in java, every dataplane updates the proof in transit (c engine",
        "over libpcap, dpdk and af_xdp, then the ebpf program) and r10 verifies it in java",
        "expected: r10 counts pass and nothing else for both profiles; each dataplane counts transit",
        "on its port 1 while the java transit counters of its controller stay at zero (no software",
        "fallback); the replies come back over plain polka tunnels (legacy polka over the same chain)",
        "generated by misc/pot/genhet.py"])
    s += topology(plan) + converge()
    s += measured([far4, far6], "r1", "r1", "r10", ("r10", name + "-r10-eth1.pcap", "r10"))
    exp = ["r10 e4 pass>0 " + ZERO_EGR, "r10 e6 pass>0 " + ZERO_EGR]
    outs = [("r10", "counters")]
    for r in ("r2", "r4", "r6", "r8"):
        exp += transit_checks(r, 1)
        outs += [(r, "counters"), (r, "install")]
    return name, s + checks(name, outs, exp)


def dp_path(name, desc, head, tail, base, hops, src, first, last, comments, transit, port):
    plan = Plan()
    far4, far6 = pot_path(plan, head, tail, base, hops, first, last)
    s = header(name, desc, comments + ["generated by misc/pot/genhet.py"])
    s += topology(plan) + converge()
    s += measured([far4, far6], src, head, tail)
    exp = ["%s potroute4:1:%d:01:0:%s/32 state=installed" % (head, base, far4),
           "%s potroute6:1:%d:01:0:%s/128 state=installed" % (head, base + 1, far6),
           "%s p4 %s" % (head, ZERO_SRV),
           "%s potprof:1:%d:01:0 state=installed" % (tail, base),
           "%s potprof:1:%d:01:0 state=installed" % (tail, base + 1),
           "%s prof:1:%d pass>0 %s" % (tail, base, ZERO_DPP),
           "%s prof:1:%d pass>0 %s" % (tail, base + 1, ZERO_DPP),
           "%s e4 pass=0 %s" % (tail, ZERO_EGR),
           "%s e6 pass=0 %s" % (tail, ZERO_EGR),
           "%s p4 %s" % (tail, ZERO_SRV)]
    outs = [(head, "install"), (tail, "counters"), (tail, "install")]
    for r in transit:
        exp += transit_checks(r, port)
        outs += [(r, "counters"), (r, "install")]
    return name, s + checks(name, outs, exp)


def het02():
    return dp_path("p4lang-polkahet02", "polka proof of transit from a pcap headend through dpdk and xsk to an xdp egress",
                   "r2", "r8", 201, [2, 3, 4, 5], "r1", 1, 6, [
                       "TC-HET (issue #51): the topology of p4lang-polkahet01",
                       "r2 exports its pot tunnels to the pcap dataplane r3 as potroute: the c engine encapsulates",
                       "r1's traffic to r10; dpdk (r5) and af_xdp (r7) update the proof in transit; the ebpf",
                       "dataplane r9 verifies it against the potprof r8 exported, then routes the inner packet to r10",
                       "expected: both potroutes installed on r2; r8's dataplane profiles count pass and nothing else",
                       "while its java profiles stay at zero; r5 and r7 count transit on port 1, java zero"],
                   ["r4", "r6"], 1)


def het03():
    return dp_path("p4lang-polkahet03", "polka proof of transit from an xdp headend through xsk and dpdk to a pcap egress",
                   "r8", "r2", 301, [5, 4, 3, 2], "r10", 6, 1, [
                       "TC-HET (issue #51): the topology of p4lang-polkahet01, in the reverse direction",
                       "r8 exports its pot tunnels to the ebpf dataplane r9 as potroute: the ebpf program encapsulates",
                       "r10's traffic to r1; af_xdp (r7) and dpdk (r5) update the proof in transit, entering on",
                       "port 2; the pcap dataplane r3 verifies it against the potprof r2 exported",
                       "expected: both potroutes installed on r8; r2's dataplane profiles count pass and nothing else",
                       "while its java profiles stay at zero; r6 and r4 count transit on port 2, java zero"],
                   ["r6", "r4"], 2)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "cfg"
    for gen in (het01, het02, het03):
        name, text = gen()
        with open(os.path.join(out, name + ".tst"), "w") as f:
            f.write(text)
        print("wrote %s" % name)


if __name__ == "__main__":
    main()
