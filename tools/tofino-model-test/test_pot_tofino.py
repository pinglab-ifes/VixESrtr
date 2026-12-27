#!/usr/bin/env python3
###############################################################################
#
# Copyright 2026-present VixESrtr contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
###############################################################################
"""Proof of transit (CRC4EVER) on tofino-model (issue #17, T2), the Tofino twin of
misc/p4bmv2/test/polka/test_pot.py.

Runs inside the open-p4studio container (inside_pot.sh): tofino-model and bf_switchd with
bf_router compiled with HAVE_POLKA_POT, the real bf_forwarder.py, and a scripted control
plane that sends freeRtr's p4lang messages as Java does. Frames are sent and captured on
the veth peers of the device ports with raw sockets (standard library only).

Every expectation comes from the golden vectors (misc/forward/pot_vectors_crc4ever.txt,
written by Java) and is recomputed with misc/pot/potref.py, which shares no code with
Java or the dataplanes; a disagreement between the two is a failure.

Sections:
  A  startup: hop hash read back as CRC-32C, lease running, tokens as validated
  B  message validation (ADR-0006 section 6): every bad field refused, nothing applied,
     a refused potroute leaves its prefix punted, never routed
  C  golden vectors of both algorithms: headend (IPv4, IPv6), transit with the bytes of
     Java, egress pass, fail (wrong proof), route-mismatch (path deviation with the
     routeID unchanged is a wrong proof; another routeID is route-mismatch), stale-epoch,
     alg-mismatch, unknown-profile, malformed, unsupported, ttl-expired, missing (header
     stripped), under enforce and monitor; the reason is read from the switch counters
  D  epoch change, legacy PolKA next to PoT
  O  ownership of a route key (ADR-0009 section 3): a delete of another kind on a potroute
     (route, myaddr, droproute; IPv4 and IPv6) is refused, counted and logged, the potroute
     stays; potroute_del never removes the controller's punt, malformed or not, and still
     removes this forwarder's own punt for a refused potroute
  H  lease clock (packet generator): stopped with the forwarder alive, PoT closes in the
     dataplane by itself and the forwarder reports it; started again, PoT resumes
  E  stale state: silent forwarder (SIGSTOP), kill -9, new forwarder, connection closed;
     the packets after the quiet period are the first since the controller stopped; on a
     closed connection each potroute is replaced by a drop on its key, so a covering route
     never takes its prefix (ADR-0009)
  G  idle timeout (issue #66)
  F  no node polynomial: potport kept out, PoT never forwarded
  R  switch restart: bf_switchd killed while the model (the ASIC) keeps forwarding with its
     tables, then restarted, and a new forwarder; PoT closes on its own and comes back
     only once installed again. tofino-model itself does not always survive (#83): when
     the model dies with bf_switchd, R2 is recorded as not verifiable, the model and
     bf_switchd are started again from cold and the kill is tried once more; when the
     restart of bf_switchd against the live model fails with a known sign in the logs,
     R3 is recorded as not verifiable and R3 and R4 are still required on a cold start.
     POT_JUMP=R runs A and then R only.

usage: test_pot_tofino.py <vectors> <potref dir> <in port> <out port> <cpu port>
"""
import os, re, signal, socket, struct, subprocess, sys, threading, time

VECTORS, REFDIR = sys.argv[1], sys.argv[2]
P_IN, P_OUT, P_CPU = sys.argv[3], sys.argv[4], sys.argv[5]
sys.path.insert(0, REFDIR)
import potref  # noqa: E402

R1 = bytes.fromhex("000000000101")
N1 = bytes.fromhex("000000000102")
N2 = "00:00:00:00:02:02"
R2 = "00:00:00:00:02:01"
FWD = ["python3", "-u", "bf_forwarder.py", "--freerouter-address", "127.0.0.1", "--freerouter-port", "9080",
       "--p4-program-name", "bf_router"]
results = []
unverifiable = []
section = ""


def check(name, ok, detail=""):
    results.append((section, name, ok))
    print("%s %-68s %s %s" % (section, name, "PASS" if ok else "FAIL", detail), flush=True)


def not_verifiable(name, why):
    """a check the emulator could not run: listed apart, never counted as passed"""
    unverifiable.append((section, name, why))
    print("%s %-68s %s %s" % (section, name, "NOT VERIFIABLE", why), flush=True)


# ---- the golden vectors, every one checked against potref first

polys, vectors = {}, []
for line in open(VECTORS):
    w = line.split()
    if not w or w[0].startswith("#"):
        continue
    if w[0] == "poly":
        polys[int(w[1])] = int(w[2], 16)
    elif w[0] == "vector":
        f = dict(x.split("=", 1) for x in w[2:] if "=" in x)
        f["name"] = w[1]
        vectors.append(f)
ref_bad = []
for v in vectors:
    if v.get("routeid") and v.get("ppath") not in (None, "-"):
        path = [int(x) for x in v["ppath"].split(",")]
        if potref.route_id(path).hex() != v["routeid"]:
            ref_bad.append(v["name"] + " routeid")
        if v.get("verifier") and "%08x" % potref.proof(int(v["palg"], 16), int(v["pid"]), path) != v["verifier"]:
            ref_bad.append(v["name"] + " verifier")
    if v["role"] == "headend" and v["alg"] == "02":
        if "%08x" % potref.seed(2, int(v["pid"]), bytes.fromhex(v["routeid"])) != v["init"]:
            ref_bad.append(v["name"] + " seed")
POT_RID = "000000000000000000004003fff0401c"       # path 2 3 4
TRANSIT_N2 = next(v for v in vectors if v["name"] == "v01-p1-transit-n2")
PLAIN_N2 = next(v for v in vectors if v["name"] == "plain-transit-n2")


# ---- the control plane side of one forwarder connection

class Controller:
    def __init__(self, srv):
        srv.settimeout(240)
        self.conn, _ = srv.accept()
        self.rf = self.conn.makefile("r")
        self.wf = self.conn.makefile("w")
        self.hello, self.states, self.counters = [], [], {}
        self.closed = False
        self.op = 100
        self.caps = []
        threading.Thread(target=self._reader, daemon=True).start()
        end = time.time() + 240
        while not self.caps and time.time() < end and not self.closed:
            time.sleep(0.2)

    def _reader(self):
        while True:
            try:
                line = self.rf.readline()
            except Exception:
                line = ""
            if line == "":
                self.closed = True
                return
            w = line.split()
            if not w:
                continue
            now = time.time()
            if w[0] == "capabilities":
                self.caps = w[1:]
            elif w[0] == "potstate":
                self.states.append((now, w[1:]))
            elif w[0] == "potport_cnt":
                self.counters[("port", int(w[1]))] = (now, [int(x) for x in w[2:]])
            elif w[0] == "potprof_cnt":
                self.counters[("prof", int(w[1]), int(w[2]))] = (now, [int(x) for x in w[3:]])

    def send(self, *lines):
        # the framing of the Java controller: servP4lang.sendLine ends every line with " \n"
        for l in lines:
            self.wf.write(l + " \n")
        self.wf.flush()

    def nextop(self):
        self.op += 1
        return self.op

    def pot(self, table, line, timeout=20):
        op = line.split()[1]
        self.send(line)
        end = time.time() + timeout
        while time.time() < end:
            for _, st in self.states:
                if st[0] == table and st[1] == op:
                    return st
            time.sleep(0.05)
        return None

    def report_after(self, key, t, timeout=15):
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
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9080))
srv.listen(1)


def start_forwarder(extra=""):
    procs["fw"] = subprocess.Popen(FWD + extra.split(), cwd="/w/p4bf",
                                   stdout=open("/w/log-forwarder.txt", "a"), stderr=subprocess.STDOUT)
    return Controller(srv)


def wait_exit(timeout=30):
    p = procs.pop("fw", None)
    if p is None:
        return True
    try:
        p.wait(timeout=timeout)
        return True
    except Exception:
        p.kill()
        return False


def fwlog():
    return open("/w/log-forwarder.txt").read()


# ---- frames on the veth peers of the device ports

def sock(port):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind(("p" + port, 0))
    return s


S_IN, S_OUT, S_CPU = sock(P_IN), sock(P_OUT), sock(P_CPU)


def drain(s):
    s.setblocking(False)
    try:
        while True:
            s.recv(65535)
    except Exception:
        pass
    s.setblocking(True)


WAIT = float(os.environ.get("POT_WAIT", "5"))
HAVE_MPLS = "-DHAVE_MPLS" in os.environ.get("POT_FLAGS", "")


def exchange(frame, wait=None):
    """send a frame on the in port, return the frames seen on the out and the CPU ports.
    tofino-model is slow: the window is long, and frames still in flight from the exchange
    before are drained first. Multicast frames (the kernel's own IPv6 traffic on the veths)
    are ignored: no frame of these tests is multicast. On the CPU port they come both
    as they are (the kernel's own, on that veth) and punted by the switch behind the
    4-byte cpu header."""
    wait = wait or WAIT
    time.sleep(0.5)
    for s in (S_OUT, S_CPU):
        drain(s)
    got = {S_OUT: [], S_CPU: []}

    def rx(s):
        s.settimeout(0.2)
        end = time.time() + wait
        while time.time() < end:
            try:
                f = s.recv(65535)
            except socket.timeout:
                continue
            if f[0] & 1 or (s is S_CPU and len(f) > 4 and f[4] & 1):
                continue
            got[s].append(f)
    th = [threading.Thread(target=rx, args=(s,)) for s in (S_OUT, S_CPU)]
    for t in th:
        t.start()
    time.sleep(0.1)
    S_IN.send(frame)
    for t in th:
        t.join()
    return got[S_OUT], got[S_CPU]


def raw(hexframe):
    """a vector frame (from the ethertype on) behind our MACs"""
    return R1 + N1 + bytes.fromhex(hexframe)


def verdict(out, cpu):
    if out:
        return "forward"
    if cpu:
        return "deliver"
    return "drop"


def ipv4(dst, payload=b"pot-tofino"):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(payload), 0x1234, 0, 64, 17, 0,
                      socket.inet_aton("10.0.1.2"), socket.inet_aton(dst))
    s = sum(struct.unpack("!10H", hdr))
    s = (s >> 16) + (s & 0xffff)
    hdr = hdr[:10] + struct.pack("!H", ~(s + (s >> 16)) & 0xffff) + hdr[12:]
    udp = struct.pack("!HHHH", 1, 2, 8 + len(payload), 0) + payload
    return R1 + N1 + b"\x08\x00" + hdr + udp


def base(c):
    c.send("ports_add %s 10 0 0 0" % P_IN, "ports_add %s 10 0 0 0" % P_OUT,
           "mtu %s 1500" % P_IN, "mtu %s 1500" % P_OUT,
           "portvrf_add %s 1" % P_IN, "portvrf_add %s 1" % P_OUT,
           "neigh4_add 4100 10.0.2.2 %s 1 %s %s" % (N2, R2, P_OUT), "nhop2port_add 4100 %s %s" % (P_OUT, P_OUT),
           "neigh6_add 4101 fe80::2 %s 1 %s %s" % (N2, R2, P_OUT), "nhop2port_add 4101 %s %s" % (P_OUT, P_OUT),
           # every address local, so a delivered packet goes to the CPU port; two halves, as
           # in the BMv2 test
           "myaddr4_add 0.0.0.0/1 -1 1", "myaddr4_add 128.0.0.0/1 -1 1",
           "myaddr6_add ::/1 -1 1", "myaddr6_add 8000::/1 -1 1", "polkaown_add 0 1")
    for i in range(1, 10):
        c.send("polkaidx_add %d 1 4100" % i)
    time.sleep(8)


def node(c, n):
    c.send("polkapoly_mod %s %d" % (P_IN, polys[n]))
    time.sleep(3)


def transit_ok(v=TRANSIT_N2):
    out, cpu = exchange(raw(v["in"]))
    ok = any(o[12:].hex() == v["out"] for o in out)
    if out and not ok:
        print("   out %s\n  want %s" % (out[0][12:70].hex(), v["out"][:116]), flush=True)
    return ok, (len(out), len(cpu))


def profile_line(op, key, verb="add"):
    return "potprof_%s %d 1 %s %s %s %s %s %s" % ((verb, op) + key)


# ================================================================== R (called at the end)

def procs_named(*names):
    """the processes of this container whose command line has a word ending in one of names"""
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            cmd = open("/proc/%s/cmdline" % d, "rb").read().split(b"\0")
        except Exception:
            continue
        if any(x.endswith(n) for x in cmd for n in names):
            pids.append(int(d))
    return pids


def switchd_procs():
    """bf_switchd and its wrapper, inside this container"""
    return procs_named(b"bf_switchd", b"run_switchd.sh")


def model_procs():
    return procs_named(b"tofino-model", b"run_tofino_model.sh")


def kill_all(pids):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def start_switchd(log):
    subprocess.Popen(["./run_switchd.sh", "-c", "/tmp/bf_router.conf", "--arch", os.environ.get("POT_ARCH", "tf1")],
                     cwd=os.environ["SDE"], stdin=subprocess.DEVNULL, stdout=open(log, "w"),
                     stderr=subprocess.STDOUT, start_new_session=True)


def tail(path, start=0):
    try:
        with open(path, errors="replace") as f:
            f.seek(start)
            return f.read()
    except OSError:
        return ""


# what tofino-model and bf_switchd leave in their logs when a restart against the live model
# goes wrong (#83): the model hangs after "Send failed", aborts on an assertion or a corrupt
# heap, or the restarted bf_switchd loses the model, crashes, or hangs at the PLL setup
MODEL_SIGNS = ["Send failed", "Assertion", "malloc_consolidate", "Aborted", "Segmentation fault", "core dumped"]
SWITCHD_SIGNS = ["Receive failed", "Segmentation fault", "Aborted", "core dumped", "ASSERTION FAILED", "HW access fails"]
model_log = "/w/log-model.txt"
colds = 0


def model_diagnosis(model_from):
    """signs that tofino-model failed since model_from in its log; "" if none"""
    mlog = tail(model_log, model_from)
    found = ["model: " + m for m in MODEL_SIGNS if m in mlog]
    if not model_procs():
        found.append("tofino-model exited")
    return ", ".join(found)


def restart_diagnosis(model_from):
    """why the restart of bf_switchd failed, from the logs and the processes; "" if nothing known"""
    found = [x for x in [model_diagnosis(model_from)] if x]
    slog = tail("/w/log-switchd-restart.txt")
    found += ["bf_switchd: " + m for m in SWITCHD_SIGNS if m in slog]
    # the PLL line is the last one, followed only by the spinner bf_switchd draws while it waits
    pll = slog.rfind("core_pll_ctrl")
    if pll >= 0 and not slog[pll:].split("\n", 1)[-1].strip("/-\\| \r\n") and switchd_procs():
        found.append("bf_switchd hangs at the PLL setup")
    return ", ".join(found)


def restart_up(timeout):
    """wait for the gRPC port of the restarted bf_switchd; give up early once the model is gone"""
    end = time.time() + timeout
    while time.time() < end:
        if grpc_up(2):
            return True
        if not model_procs():
            return False
    return False


def cold_start():
    """tofino-model and bf_switchd started again from nothing, as inside_pot.sh does"""
    global model_log, colds
    colds += 1
    model_log = "/w/log-model-cold%d.txt" % colds
    kill_all(switchd_procs())
    kill_all(model_procs())
    time.sleep(2)
    arch = os.environ.get("POT_ARCH", "tf1")
    subprocess.Popen(["./run_tofino_model.sh", "-p", "bf_router", "-c", "/tmp/bf_router.conf", "-f", "/tmp/ports.json",
                      "--arch", arch] + os.environ.get("POT_MODEL_LOG", "-q").split(),
                     cwd=os.environ["SDE"], stdin=subprocess.DEVNULL, stdout=open(model_log, "w"),
                     stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(5)
    start_switchd("/w/log-switchd-cold%d.txt" % colds)
    return grpc_up(360)


def grpc_up(timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", 50052), 1).close()
            return True
        except OSError:
            time.sleep(2)
    return False


def headend_split():
    out, cpu = exchange(ipv4("10.9.9.9"))
    return [o for o in out if o[12:14] == b"\x88\xb5"], [o for o in out if o[12:14] != b"\x88\xb5"], cpu


def install_pot(c):
    c.pot("potport", "potport_add %d %s 01,02" % (c.nextop(), P_IN))
    c.pot("potprof", "potprof_add %d 1 101 01 0 enforce %s %s" % (c.nextop(), POT_RID, "9944875d"))
    c.pot("potroute4", "potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000" % (c.nextop(), POT_RID))


def section_r():
    global section
    section = "R"
    print("== R: switch restart", flush=True)
    # the kill and the lease (R0 to R2) are tried once more after a cold start when the model
    # itself dies with bf_switchd (#83): with no dataplane left, "PoT dropped" would prove nothing
    for attempt in (1, 2):
        again = "" if attempt == 1 else ", again after a cold start"
        c = start_forwarder()
        base(c)
        node(c, 2)
        install_pot(c)
        ok, d = transit_ok()
        check("R0 PoT transit forwarded" + again, ok, str(d))
        pot_out, plain_out, cpu = headend_split()
        check("R0 headend encapsulates" + again, len(pot_out) == 1 and not plain_out,
              "pot=%d plain=%d" % (len(pot_out), len(plain_out)))
        model_from = os.path.getsize(model_log)
        pids = switchd_procs()
        kill_all(pids)
        t = time.time()
        while not c.closed and time.time() - t < 15:
            time.sleep(0.1)
        took = time.time() - t
        check("R1 bf_switchd killed: the forwarder exits, the connection closes" + again,
              bool(pids) and c.closed and wait_exit(15), "pids %s, %.1f s" % (pids, took))
        time.sleep(max(0.0, 5 - (time.time() - t)))
        c.close()
        why = model_diagnosis(model_from)
        if not why:
            break
        not_verifiable("R2 the lease closes PoT on a live dataplane" + again,
                       "%s when bf_switchd was killed (#83)" % why)
        t = time.time()
        up = cold_start()
        check("R2 tofino-model and bf_switchd started again from cold" + again, up, "%.0f s" % (time.time() - t))
        if not up:
            return
    # after two deaths of the model the switch is already a cold boot: R3 and R4 check it
    if not why:
        # the dataplane keeps its tables without its software, as an ASIC does: plain PolKA
        # still forwarded shows that the drop of PoT below is the lease, not a dead switch
        ok, d = transit_ok(PLAIN_N2)
        check("R2 switch software dead: the dataplane still forwards plain PolKA from its tables", ok, str(d))
        ok, d = transit_ok()
        check("R2 switch software dead, 5 s later: PoT transit dropped", not ok and d == (0, 0), str(d))
        pot_out, plain_out, cpu = headend_split()
        check("R2 switch software dead: potroute traffic dropped, never sent plain",
              not pot_out and not plain_out and not cpu,
              "pot=%d plain=%d cpu=%d" % (len(pot_out), len(plain_out), len(cpu)))
        start_switchd("/w/log-switchd-restart.txt")
        t = time.time()
        # a restart takes about 25 s
        up = restart_up(120)
        why = "" if up else restart_diagnosis(model_from)
        if up or not why:
            # no known failure of the emulator in the logs: a restart that does not come up fails
            check("R3 bf_switchd restarted", up, "%.0f s" % (time.time() - t))
            if not up:
                return
        else:
            # the emulator did not survive the restart (#83). What R3 and R4 check about PoT
            # is still required, on a cold start of the model and bf_switchd
            not_verifiable("R3 bf_switchd restarted against the live model", "%s (#83), %.0f s" % (why, time.time() - t))
            t = time.time()
            up = cold_start()
            check("R3 tofino-model and bf_switchd started again from cold", up, "%.0f s" % (time.time() - t))
            if not up:
                return
    time.sleep(10)
    ok, d = transit_ok()
    # recorded, not required: whether the restart cleared the tables of the dataplane
    pok, pd = transit_ok(PLAIN_N2)
    check("R3 restarted, no controller yet: PoT transit not forwarded", not ok,
          "%s; plain PolKA %s %s" % (d, "still forwarded (tables kept)" if pok else "not forwarded (tables cleared)", pd))
    pot_out, plain_out, cpu = headend_split()
    check("R3 restarted, no controller yet: no potroute traffic, never plain", not pot_out and not plain_out,
          "pot=%d plain=%d cpu=%d" % (len(pot_out), len(plain_out), len(cpu)))
    log0 = len(fwlog())
    c = start_forwarder()
    log = fwlog()[log0:]
    check("R4 new forwarder: hop hash confirmed and the lease clock anchored in every pipe again",
          "pot: ready" in log and "pot: lease clock anchored in every pipe" in log,
          (re.findall(r"pot: (lease clock .*|hop hash is not.*|.*disabled.*)", log) or ["-"])[-1][:100])
    base(c)
    node(c, 2)
    ok, d = transit_ok()
    check("R4 new forwarder, before potport: PoT transit not forwarded", not ok, str(d))
    install_pot(c)
    ok, d = transit_ok()
    check("R4 new forwarder, reinstalled: PoT transit forwarded", ok, str(d))
    pot_out, plain_out, cpu = headend_split()
    check("R4 reinstalled: headend encapsulates again", len(pot_out) == 1 and not plain_out,
          "pot=%d plain=%d" % (len(pot_out), len(plain_out)))
    c.close()
    wait_exit()


def finish():
    log = fwlog()
    if "Traceback" in log:
        print(log[log.index("Traceback"):][:3000])
        results.append(("-", "forwarder traceback", False))
    by = {}
    for s, _, ok in results:
        by.setdefault(s, [0, 0])
        by[s][0] += 1
        by[s][1] += 0 if ok else 1
    print("SECTIONS: " + ", ".join("%s %d/%d" % (s, n - f, n) for s, (n, f) in sorted(by.items())))
    for s, name, why in unverifiable:
        print("NOT VERIFIABLE: %s %s: %s" % (s, name, why))
    fails = sum(1 for _, _, ok in results if not ok)
    print("RESULT: %d checks, %d failed" % (len(results), fails))
    sys.stdout.flush()
    os._exit(0 if fails == 0 else 1)


# ================================================================== A
c = start_forwarder()
section = "A"
print("== A: startup", flush=True)
check("A0 golden vectors agree with potref (routeID, verifier, 0x02 seed)", not ref_bad, " ".join(ref_bad[:5]))
log = fwlog()
check("A1 hop hash read back from the switch as CRC-32C, PoT ready", "pot: ready" in log,
      (re.findall(r"pot: hop hash configuration read back: (.*)", log) or ["-"])[-1][:120])
pot_caps = [t for t in c.caps if t == "pot" or t.startswith("pot-")]
validated = re.search(r'^POT_VALIDATED = "(.*)"', open("/w/p4bf/rare/api/pot.py").read(), re.M).group(1).split()
check("A2 tokens announced are exactly POT_VALIDATED (%s)" % (" ".join(validated) or "none"), pot_caps == validated, str(pot_caps))
check("A2 both CRC4EVER algorithms, verify and enforce announced",
      {"pot", "pot-verify", "pot-enforce", "pot-crc4ever-crc32c", "pot-crc4ever-crc32c-rb"} <= set(pot_caps), str(pot_caps))
JUMP = os.environ.get("POT_JUMP")
check("A3 lease clock: the packet generator of every pipe anchors the controller's number",
      "pot: lease clock anchored in every pipe" in log,
      (re.findall(r"pot: lease clock (anchored in every pipe.*|does not anchor.*|\(packet generator\).*)", log) or ["-"])[-1][:120])

if JUMP == "R":
    c.close()
    wait_exit()
    section_r()
    finish()

# ================================================================== B
section = "B"
print("== B: message validation", flush=True)
base(c)
node(c, 2)
R = POT_RID
bad = [
    ("potport", "potport_add 0 1 01", "bad-op"),
    ("potport", "potport_add 007 1 01", "bad-op"),
    ("potport", "potport_add {op} -1 01", "bad-port"),
    ("potport", "potport_add {op} 1 01,03", "bad-alg"),
    ("potport", "potport_add {op} 1 1", "bad-alg"),
    ("potport", "potport_add {op} 1 01 extra", "bad-count"),
    ("potprof", "potprof_add {op} x 101 01 0 enforce %s 9944875d" % R, "bad-vrf"),
    ("potprof", "potprof_add {op} 1 0 01 0 enforce %s 9944875d" % R, "bad-profile"),
    ("potprof", "potprof_add {op} 1 101 0A 0 enforce %s 9944875d" % R, "bad-alg"),
    ("potprof", "potprof_add {op} 1 101 10 0 enforce %s 9944875d" % R, "unsupported-alg"),
    ("potprof", "potprof_add {op} 1 101 01 256 enforce %s 9944875d" % R, "bad-epoch"),
    ("potprof", "potprof_add {op} 1 101 01 0 off %s 9944875d" % R, "bad-policy"),
    ("potprof", "potprof_add {op} 1 101 01 0 enforce %s 9944875d" % R[:-2], "bad-routeid"),
    ("potprof", "potprof_add {op} 1 101 01 0 enforce %s 9944875D" % R, "bad-payload"),
    ("potprof", "potprof_add {op} 1 101 01 0 enforce %s 9944875d x" % R, "bad-count"),
    ("potroute4", "potroute4_add {op} 10.9.9.0/33 4100 10.0.2.2 1 %s 101 01 0 static 00000000" % R, "bad-prefix"),
    ("potroute4", "potroute4_add {op} 10.9.9.0/24 x 10.0.2.2 1 %s 101 01 0 static 00000000" % R, "bad-nexthop"),
    ("potroute4", "potroute4_add {op} 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 random 00000000" % R, "bad-mode"),
    ("potroute4", "potroute4_add {op} 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 000000" % R, "bad-payload"),
    ("potroute6", "potroute6_add {op} 2001:db8:9::/129 4101 fe80::2 1 %s 101 01 0 static 00000000" % R, "bad-prefix"),
]
for table, line, reason in bad:
    st = c.pot(table, line.format(op=c.nextop()))
    got = " ".join(st[6:]) if st else "no answer"
    check("B %-9s %-16s refused" % (table, reason), got == "fail " + reason, got)
out, cpu = exchange(ipv4("10.9.9.9"))
check("B refused potroute: prefix punted to the CPU (software path), not routed", not out and len(cpu) == 1,
      "out=%d cpu=%d" % (len(out), len(cpu)))
st = c.pot("potport", "potport_add %d %s 01,02" % (c.nextop(), P_IN))
check("B valid potport accepted", st is not None and st[-1] == "ok", str(st))

# ================================================================== C
section = "C"
print("== C: golden vectors", flush=True)
cur_node = 2
prof_key = None
counts = {"total": 0, "skipped": 0}
ONLY = os.environ.get("POT_ONLY")    # debugging: only the vectors whose name matches, then stop
for v in vectors:
    if ONLY and not re.search(ONLY, v["name"]):
        continue
    counts["total"] += 1
    name = v["name"]
    if v["role"] == "headend":
        if not v["in"].startswith(("0800", "86dd")):
            print("skip %s: inner %s is not routed by this runner" % (name, v["in"][:4]))
            counts["skipped"] += 1
            continue
        afi = "4" if v["in"].startswith("0800") else "6"
        pfx, nh, hop = ("2.2.2.0/24", "10.0.2.2", 4100) if afi == "4" else ("4321::/16", "fe80::2", 4101)
        st = c.pot("potroute" + afi, "potroute%s_add %d %s %d %s 1 %s %s %s %s static %s" % (
            afi, c.nextop(), pfx, hop, nh, v["routeid"], v["pid"], v["alg"], v["pepoch"], v["init"]))
        out, cpu = exchange(raw(v["in"]))
        exp = bytes.fromhex(v["out"])
        good = st is not None and st[-1] == "ok" and len(out) == 1
        if good:
            o = out[0][12:]
            good = o[0:3] == exp[0:3] and o[4:4 + 2 + 16 + 8 + 4] == exp[4:4 + 2 + 16 + 8 + 4]
        check("C %-34s headend" % name, good, "out=%d cpu=%d %s" % (len(out), len(cpu), out[0][12:52].hex() if out else ""))
        c.pot("potroute" + afi, "potroute%s_del %d %s %d %s 1 %s %s %s %s static %s" % (
            afi, c.nextop(), pfx, hop, nh, v["routeid"], v["pid"], v["alg"], v["pepoch"], v["init"]))
        continue
    n = int(v["node"])
    if n != cur_node:
        node(c, n)
        cur_node = n
    c.pot("potport", "potport_mod %d %s %s" % (c.nextop(), P_IN, v["accept"]))
    expected = v["reason"]
    if prof_key is not None:
        c.pot("potprof", profile_line(c.nextop(), prof_key, "del"))
        prof_key = None
    if v["pid"] != "-":
        if v["ppath"] == "-" or v["ppolicy"] == "off":
            if v["in"].startswith("88b5"):
                expected = "unknown-profile"
        else:
            prof_key = (v["pid"], v["palg"], v["pepoch"], v["ppolicy"], v["routeid"], v["verifier"])
            st = c.pot("potprof", profile_line(c.nextop(), prof_key))
            if st is None or st[-1] != "ok":
                check("C %-34s profile installed" % name, False, str(st))
                continue
    pid = int(v["pid"]) if (v["pid"] != "-" and prof_key) else None
    port = int(P_IN)
    t = time.time()
    before_port = c.report_after(("port", port), t) or [0] * 5
    before_prof = (c.report_after(("prof", 1, pid), t) or [0] * 7) if pid else None
    out, cpu = exchange(raw(v["in"]))
    got = verdict(out, cpu)
    t = time.time()
    after_port = c.report_after(("port", port), t) or before_port
    after_prof = (c.report_after(("prof", 1, pid), t) or before_prof) if pid else None
    dport = [a - b for a, b in zip(after_port, before_port)]
    dprof = [a - b for a, b in zip(after_prof, before_prof)] if after_prof else [0] * 7
    reason = "?"
    if got == "forward":
        reason = "transit"
    elif dport[1]:
        reason = "ttl-expired"
    elif dport[2]:
        reason = "malformed"
    elif dport[3]:
        reason = "unsupported"
    elif dport[4]:
        reason = "unknown-profile"
    else:
        for i, r in enumerate(("pass", "fail", "route-mismatch", "stale-epoch", "alg-mismatch", "missing")):
            if dprof[i]:
                reason = r
                break
    if reason == "?" and v["in"].startswith("8842") and got == "deliver":
        reason = "plain"
    if reason == "?" and v["in"].startswith("8842") and got == "drop" and v["reason"] == "ttl-expired":
        reason = "ttl-expired"
    want = v["result"]
    if not HAVE_MPLS and v["result"] == "deliver" and v["in"][8:12] == "8847":
        # the profile has no MPLS: the inner packet is verified (counted) but cannot be routed
        want = "drop"
        name = name + " (no MPLS)"
    good = got == want and reason == expected
    if (not good and want == "drop" and expected == "malformed" and got == "drop" and reason == "?"
            and len(raw(v["in"])) < 60):
        # shorter than an Ethernet frame: the MAC pads it to 60 bytes with zeros, the PoT
        # headers parse in full, and the headers after them end past the frame. The Tofino
        # parser drops it there (PartialHdr), before any table: dropped as the reference
        # says, but no counter sees it, so the reason is not observable on Tofino
        good = True
        name = name + " (parser drop, uncounted)"
    if good and got == "forward":
        good = len(out) == 1 and out[0][12:].hex() == v["out"]
    detail = "" if good else "expected %s/%s" % (want, expected)
    if not good and got == "forward" and out:
        o, e = out[0][12:].hex(), v["out"]
        detail += " got %s want %s" % (o[:80], e[:80])
    if not good and cpu:
        detail += " cpu %d: %s" % (len(cpu), " ".join(f[:48].hex() for f in cpu[:3]))
    check("C %-34s %s/%s" % (name, got, reason), good, detail)
if prof_key is not None:
    c.pot("potprof", profile_line(c.nextop(), prof_key, "del"))
print("golden vectors: %d, skipped %d" % (counts["total"], counts["skipped"]))
if ONLY:
    print("POT_ONLY=%s: stopping after these vectors" % ONLY)
    print("RESULT: %d checks, %d failed" % (len(results), sum(1 for _, _, ok in results if not ok)))
    os._exit(0)

# path deviation with the routeID unchanged: a node outside the path rewrites the proof
section = "C"
node(c, 4)
c.pot("potport", "potport_mod %d %s 01,02" % (c.nextop(), P_IN))
egress = next(v for v in vectors if v["name"] == "v01-p1-egress-n4")
key = ("101", "01", "0", "enforce", egress["routeid"], egress["verifier"])
c.pot("potprof", profile_line(c.nextop(), key))
# the packet that went 2 > 5 > 4 instead of 2 > 3 > 4: same routeID; node 5 adds its own
# hop, with the next hop it decodes from the routeID
dev = bytearray(bytes.fromhex(egress["in"]))
rid = bytes.fromhex(egress["routeid"])
p2 = potref.hop(0, polys[2], potref.decode(rid, 2))
dev_proof = potref.hop(p2, polys[5], potref.decode(rid, 5))
dev[2 + 20 + 8:2 + 20 + 12] = dev_proof.to_bytes(4, "big")
t = time.time()
b = c.report_after(("prof", 1, 101), t) or [0] * 7
out, cpu = exchange(raw(dev.hex()))
a = c.report_after(("prof", 1, 101), time.time()) or b
check("C path deviation, routeID unchanged (2>5>4): dropped as fail under enforce",
      verdict(out, cpu) == "drop" and a[1] - b[1] == 1, "proof %08x, counts %s" % (dev_proof, [x - y for x, y in zip(a, b)]))
c.pot("potprof", profile_line(c.nextop(), key, "del"))
key = ("101", "01", "0", "monitor", egress["routeid"], egress["verifier"])
c.pot("potprof", profile_line(c.nextop(), key))
out, cpu = exchange(raw(dev.hex()))
check("C path deviation under monitor: delivered and counted", verdict(out, cpu) == "deliver")
c.pot("potprof", profile_line(c.nextop(), key, "del"))

# ================================================================== D
section = "D"
print("== D: epoch change, legacy PolKA next to PoT", flush=True)
node(c, 4)
st = c.pot("potprof", "potprof_add %d 1 101 01 0 enforce %s %s" % (c.nextop(), egress["routeid"], egress["verifier"]))
out, cpu = exchange(raw(egress["in"]))
check("D1 epoch 0 installed: epoch-0 packet delivered", verdict(out, cpu) == "deliver")
st = c.pot("potprof", "potprof_mod %d 1 101 01 1 enforce %s %s" % (c.nextop(), egress["routeid"], egress["verifier"]))
out, cpu = exchange(raw(egress["in"]))
after = c.report_after(("prof", 1, 101), time.time())
check("D2 epoch 1 acknowledged: epoch-0 packet dropped as stale-epoch",
      st is not None and st[-1] == "ok" and verdict(out, cpu) == "drop" and after and after[3] >= 1, str(after))
epoch1 = bytearray(bytes.fromhex(egress["in"]))
epoch1[2 + 20 + 3] = 1
out, cpu = exchange(raw(epoch1.hex()))
check("D3 epoch-1 packet delivered", verdict(out, cpu) == "deliver")
c.pot("potprof", "potprof_del %d 1 101 01 1 enforce %s %s" % (c.nextop(), egress["routeid"], egress["verifier"]))
node(c, 2)
ok, d = transit_ok(PLAIN_N2)
check("D5 plain PolKA transit forwarded with PoT enabled, bytes as in Java", ok, str(d))
ok, d = transit_ok()
check("D6 PoT transit forwarded, proof updated as in Java", ok, str(d))

# ================================================================== O
section = "O"
print("== O: ownership of a route key (ADR-0009 section 3)", flush=True)


def ipv6(dst, payload=b"pot-tofino"):
    udp = struct.pack("!HHHH", 1, 2, 8 + len(payload), 0) + payload
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(udp), 17, 64, socket.inet_pton(socket.AF_INET6, "2001:db8:1::2"),
                      socket.inet_pton(socket.AF_INET6, dst))
    return R1 + N1 + b"\x86\xdd" + hdr + udp


def kind(frame):
    """what the switch does with a frame: pot (encapsulated), plain (routed), punt, drop"""
    out, cpu = exchange(frame)
    if any(o[12:14] == b"\x88\xb5" for o in out):
        return "pot"
    if out:
        return "plain"
    return "punt" if cpu else "drop"


log0 = len(fwlog())


def refused():
    m = re.findall(r"ownership-refused (\d+)", fwlog()[log0:])
    return int(m[-1]) if m else 0


def pr4(verb, alg="01"):
    return "potroute4_%s %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 %s 0 static 00000000" % (verb, c.nextop(), POT_RID, alg)


def pr6(verb):
    return "potroute6_%s %d 2001:db8:9::/48 4101 fe80::2 1 %s 101 01 0 static 00000000" % (verb, c.nextop(), POT_RID)


def answer(st):
    return " ".join(st[6:]) if st else "no answer"


V4, V6 = ipv4("10.9.9.9"), ipv6("2001:db8:9::9")
c.pot("potprof", "potprof_add %d 1 101 01 0 enforce %s %s" % (c.nextop(), POT_RID, "9944875d"))
# covering routes: a key left to them shows as plain, the leak ADR-0009 prevents
c.send("route4_add 10.9.0.0/16 4100 10.0.2.2 1", "route6_add 2001:db8::/32 4101 fe80::2 1")
time.sleep(2)
k4, k6 = kind(V4), kind(V6)
# 10.9.9.0/24 still holds the forwarder's own punt from the refused potroutes of section B
check("O0 covering routes: IPv6 forwarded plain, IPv4 still on section B's fallback punt", k4 == "punt" and k6 == "plain",
      "%s %s" % (k4, k6))
st4, st6 = c.pot("potroute4", pr4("add")), c.pot("potroute6", pr6("add"))
k4, k6 = kind(V4), kind(V6)
check("O1 potroute4 and potroute6 installed: the headend encapsulates",
      answer(st4) == "ok" and answer(st6) == "ok" and k4 == "pot" and k6 == "pot",
      "%s %s, %s %s" % (answer(st4), answer(st6), k4, k6))
n = 0
for msg in ("route4_del 10.9.9.0/24 4100 10.0.2.2 1", "myaddr4_del 10.9.9.0/24 -1 1", "droproute4_del 10.9.9.0/24 1",
            "route6_del 2001:db8:9::/48 4101 fe80::2 1", "myaddr6_del 2001:db8:9::/48 -1 1"):
    n += 1
    c.send(msg)
    time.sleep(1)
    k = kind(V6 if msg[msg.index("_") - 1] == "6" else V4)
    check("O2 %-14s on a potroute: refused, still encapsulated, counted" % msg.split()[0],
          k == "pot" and refused() == n and not c.closed, "%s, ownership-refused %d" % (k, refused()))
check("O2 every refusal logged once", len(re.findall(r"on a key holding a potroute refused", fwlog()[log0:])) == n)
st4, st6 = c.pot("potroute4", pr4("del")), c.pot("potroute6", pr6("del"))
k4, k6 = kind(V4), kind(V6)
check("O3 potroute_del removes the potroute: the covering route forwards plain",
      answer(st4) == "ok" and answer(st6) == "ok" and k4 == "plain" and k6 == "plain",
      "%s %s, %s %s" % (answer(st4), answer(st6), k4, k6))
c.send("myaddr4_add 10.9.9.0/24 -1 1")
time.sleep(1)
k = kind(V4)
check("O4 the controller's punt installed", k == "punt", k)
st = c.pot("potroute4", pr4("del"))
k = kind(V4)
check("O4 potroute_del on the controller's punt: fail ownership-refused, punt kept",
      answer(st) == "fail ownership-refused" and k == "punt" and refused() == n + 1,
      "%s, %s, ownership-refused %d" % (answer(st), k, refused()))
st = c.pot("potroute4", pr4("del", "7f"))
k = kind(V4)
check("O4 malformed potroute_del on the controller's punt: refused as malformed, punt kept, counted",
      answer(st) == "fail unsupported-alg" and k == "punt" and refused() == n + 2,
      "%s, %s, ownership-refused %d" % (answer(st), k, refused()))
c.send("myaddr4_del 10.9.9.0/24 -1 1")
time.sleep(1)
k = kind(V4)
check("O5 myaddr_del removes the controller's punt: the covering route forwards plain", k == "plain", k)
st = c.pot("potroute4", pr4("add", "7f"))
k = kind(V4)
check("O6 refused potroute: its prefix punted by the forwarder, never plain",
      answer(st) == "fail unsupported-alg" and k == "punt", "%s, %s" % (answer(st), k))
st = c.pot("potroute4", pr4("del"))
k = kind(V4)
check("O6 potroute_del removes the forwarder's own punt", answer(st) == "ok" and k == "plain", "%s, %s" % (answer(st), k))
c.send("route4_del 10.9.0.0/16 4100 10.0.2.2 1", "route6_del 2001:db8::/32 4101 fe80::2 1")
c.pot("potprof", "potprof_del %d 1 101 01 0 enforce %s %s" % (c.nextop(), POT_RID, "9944875d"))
check("O7 forwarder connected throughout", not c.closed and procs["fw"].poll() is None)

# ================================================================== H
section = "H"
print("== H: lease clock", flush=True)


def clock_app(enable):
    """the PoT timer application of the packet generator, from a client of its own"""
    import bfrt_grpc.client as gc
    ci = gc.ClientInterface("127.0.0.1:50052", client_id=20, device_id=0)
    try:
        app = ci.bfrt_info_get("bf_router").table_get("pktgen.app_cfg")
        app.entry_mod(gc.Target(device_id=0, pipe_id=0xFFFF), [app.make_key([gc.KeyTuple("app_id", 1)])],
                      [app.make_data([gc.DataTuple("app_enable", bool_val=enable)])], p4_name="bf_router")
    finally:
        ci.tear_down_stream()


log0 = len(fwlog())
ok, d = transit_ok()
check("H0 clock running: PoT transit forwarded", ok, str(d))
clock_app(False)
time.sleep(5)
ok, d = transit_ok()
check("H1 clock stopped, forwarder alive and renewing: PoT transit dropped", not ok and d == (0, 0), str(d))
ok, d = transit_ok(PLAIN_N2)
check("H1 clock stopped: plain PolKA still forwarded", ok, str(d))
time.sleep(3)
check("H2 the forwarder reports the stopped clock", "lease clock stopped" in fwlog()[log0:])
clock_app(True)
time.sleep(2)
ok, d = transit_ok()
check("H3 clock started again: PoT transit forwarded", ok, str(d))
time.sleep(6)
check("H3 the forwarder reports the clock running again", "lease clock running again" in fwlog()[log0:])

# ================================================================== E
section = "E"
print("== E: stale state", flush=True)
c.pot("potprof", "potprof_add %d 1 101 01 0 enforce %s %s" % (c.nextop(), POT_RID, "9944875d"))
c.pot("potroute4", "potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000" % (c.nextop(), POT_RID))


def headend_frames():
    out, cpu = exchange(ipv4("10.9.9.9"))
    return [o for o in out if o[12:14] == b"\x88\xb5"], [o for o in out if o[12:14] != b"\x88\xb5"], cpu


pot_out, plain_out, cpu = headend_frames()
check("E0 headend encapsulates with a live lease", len(pot_out) == 1 and not plain_out, "pot=%d plain=%d" % (len(pot_out), len(plain_out)))
os.kill(procs["fw"].pid, signal.SIGSTOP)
time.sleep(5)
ok, d = transit_ok()
check("E1 forwarder silent 5 s: PoT transit dropped", not ok and d == (0, 0), str(d))
pot_out, plain_out, cpu = headend_frames()
check("E1 forwarder silent: potroute traffic dropped, never sent plain", not pot_out and not plain_out and not cpu)
ok, d = transit_ok(PLAIN_N2)
check("E1 forwarder silent: plain PolKA still forwarded", ok, str(d))
os.kill(procs["fw"].pid, signal.SIGCONT)
time.sleep(3)
ok, d = transit_ok()
check("E1 forwarder resumed: lease renewed, PoT transit forwarded again", ok, str(d))
procs["fw"].send_signal(signal.SIGKILL)
procs["fw"].wait()
procs.pop("fw")
end = time.time() + 5
while not c.closed and time.time() < end:
    time.sleep(0.1)
check("E2 kill -9: the controller sees the connection close", c.closed)
time.sleep(5)
ok, d = transit_ok()
check("E2 kill -9, 5 s later: PoT transit dropped", not ok and d == (0, 0), str(d))
pot_out, plain_out, cpu = headend_frames()
check("E2 kill -9: potroute traffic dropped, never sent plain", not pot_out and not plain_out and not cpu)
ok, d = transit_ok(PLAIN_N2)
check("E2 kill -9: plain PolKA still forwarded", ok, str(d))
c.close()
c = start_forwarder()
base(c)
node(c, 2)
ok, d = transit_ok()
check("E3 new forwarder, before potport: PoT transit not forwarded", not ok, str(d))
c.pot("potport", "potport_add %d %s 01,02" % (c.nextop(), P_IN))
ok, d = transit_ok()
check("E3 new forwarder, reinstalled: PoT transit forwarded", ok, str(d))
c.pot("potroute4", "potroute4_add %d 10.9.9.0/24 4100 10.0.2.2 1 %s 101 01 0 static 00000000" % (c.nextop(), POT_RID))
# a covering route: a potroute deleted on the closed connection would leave its key to it
c.send("route4_add 10.9.0.0/16 4100 10.0.2.2 1")
time.sleep(2)
pot_out, plain_out, cpu = headend_frames()
check("E3 potroute over a covering route: the headend encapsulates", len(pot_out) == 1 and not plain_out,
      "pot=%d plain=%d" % (len(pot_out), len(plain_out)))
c.close()
check("E4 connection closed: the forwarder exits", wait_exit())
ok, d = transit_ok()
check("E4 connection closed: PoT transit dropped at once", not ok, str(d))
pot_out, plain_out, cpu = headend_frames()
check("E4 connection closed: the potroute key drops, never plain, never punted, not left to the covering route",
      not pot_out and not plain_out and not cpu, "pot=%d plain=%d cpu=%d" % (len(pot_out), len(plain_out), len(cpu)))
check("E4 forwarder logged the shutdown", "control connection lost, removing proof of transit state" in fwlog())
check("E4 forwarder replaced the potroute by a drop", "pot: potroute4 10.9.9.0/24 vrf 1 replaced by a drop" in fwlog())

# ================================================================== G
section = "G"
print("== G: idle timeout (issue #66)", flush=True)
IDLE = 8
log0 = len(fwlog())
c = start_forwarder("--pot-idle %d" % IDLE)
base(c)
node(c, 2)
c.pot("potport", "potport_add %d %s 01,02" % (c.nextop(), P_IN))
end = time.time() + 2.5 * IDLE
while time.time() < end:
    c.send("keepalive")
    time.sleep(2)
check("G1 keepalives every 2 s for %.0f s: still connected" % (2.5 * IDLE), not c.closed and procs["fw"].poll() is None)
ok, d = transit_ok()
check("G1 keepalives: PoT transit forwarded", ok, str(d))
last = time.time()
c.send("keepalive")
while not c.closed and time.time() - last < IDLE + 15:
    time.sleep(0.1)
took = time.time() - last
check("G2 silent controller: connection closed after the timeout", c.closed and IDLE <= took <= IDLE + 5,
      "%.1f s for %d s" % (took, IDLE))
check("G2 silent controller: the forwarder exits", wait_exit())
ok, d = transit_ok()
check("G2 silent controller: PoT transit dropped", not ok and d == (0, 0), str(d))
ok, d = transit_ok(PLAIN_N2)
check("G2 silent controller: plain PolKA still forwarded", ok, str(d))
check("G2 forwarder logged the idle timeout", "idle timeout %d s)" % IDLE in fwlog()[log0:])
c.close()

# ================================================================== F
section = "F"
print("== F: no confirmed node polynomial", flush=True)
c = start_forwarder()
base(c)
st = c.pot("potport", "potport_add %d %s 01,02" % (c.nextop(), P_IN))
check("F1 potport accepted, kept out of the switch until polkapoly", st is not None and st[-1] == "ok", str(st))
ok, d = transit_ok()
check("F2 PoT transit not forwarded without a node polynomial", not ok, str(d))
node(c, 2)
ok, d = transit_ok()
check("F3 polkapoly confirmed: PoT transit forwarded", ok, str(d))
c.close()
wait_exit()

section_r()
finish()
