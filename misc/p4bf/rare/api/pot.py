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
"""Proof of transit (CRC4EVER) on Tofino, issue #17: the controller side of
include/ig_ctl_polka.p4 and include/ig_ctl_pot.p4 (compile flag HAVE_POLKA_POT).

The rules are those of the BMv2 forwarder (misc/p4bmv2/forwarder.py, PotState) and of
ADR-0006, over BfRuntime:
- nothing is installed before the CRC-32C configuration of the hop hash has been read
  back from the switch and matches, and the lease runs (ready);
- potport entries are installed only with a confirmed node polynomial (polkapoly), which
  is the CRC4EVER node identifier;
- every message is validated in full, applied in full or not at all, and answered with
  exactly one potstate (ADR-0006 sections 5 and 6);
- a potroute that cannot be applied leaves its prefix punted to Java, never to a less
  specific route (section 4);
- the lease (ig_ctl_pot.p4): a new nonzero sequence number every second, 0 at startup
  and on shutdown; the dataplane drops every PoT path 3 s after the last change. The
  deadline is anchored by a timer application of the packet generator of every pipe (the
  lease clock); PoT is ready only once every pipe has anchored the controller's number;
- no line from the controller for idle_s seconds counts as a lost connection (#66).
Errors of the switch raise here: the generic writer of rare/ only logs them.
"""
import os
import socket
import sys
import threading
import time

import bfrt_grpc.client as gc

POT_REFRESH_S = 1.0
POT_COUNTERS_S = 2.0
POT_PORT_SLOTS = 256        # POT_PORT_TABLE_SIZE in include/cst_table_size.p4
POT_PROF_SLOTS = 512        # POT_PROF_TABLE_SIZE
POT_ALGS = (1, 2)           # crc4ever-crc32c, crc4ever-crc32c-rb
# the capabilities announced to Java (ADR-0006 section 3), approved by the maintainer on
# 2026-12-23 after T2 (tofino-model, both profiles, docs/research/pot/evidence/tofino/t2/)
# and TC-HET (polkahet26-31, evidence/tofino/het/). They are announced only once the hop hash
# is confirmed and the lease clock anchors in every pipe (tokens(), start()); otherwise none,
# and Java keeps proof of transit in software. Functional validation on tofino-model only.
POT_VALIDATED = "pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb"
# CRC-32C (ADR-0003) of the hop, CRC32C(nodeID || next || proof), 80 bits. Tofino computes a
# CRC with init 0 and no final XOR and adds a seed, XORed into the result: init and final XOR
# 0xFFFFFFFF are, for an input of fixed length, the constant 0xe3ddf06b (the seed bf-p4c
# derives from the CRCPolynomial of ig_ctl_polka.p4; potref: crc32c(10 zero bytes) XOR the
# pure CRC of them). The driver reports the compiled hash only as "pre_defined", without its
# polynomial, so the controller programs it explicitly and confirms every field by reading
# it back (issue #17, T2). Every target computes a pure CRC plus a seed the same way.
POT_HOP_SEED = 0xE3DDF06B
# the lease clock: a timer application of the packet generator of each pipe
# (include/cst_cpu_port.p4). POT_PKTGEN_APP must match POT_PKTGEN_APP there, and is not 0.
POT_PKTGEN_APP = 1
POT_CLOCK_NS = 100 * 1000 * 1000
POT_CLOCK_LEN = 64
POT_CLOCK_OFFSET = 16384 - 64     # the last 64 bytes of the 16 kB generator buffer
POT_CLOCK_WAIT_S = 2.0            # every pipe must anchor a new number within this
POT_CLOCK_CHECK = 5               # renewals between two checks of the clock
CRC32C = {"polynomial": 0x1EDC6F41, "init": 0, "final_xor": 0, "reverse": True, "hash_bit_width": 32}


def hash_fields(cfg):
    """the fields of a <hash>.algorithm default entry, integers and booleans"""
    out = {}
    for k, v in cfg.items():
        out[k] = int.from_bytes(v, "big") if isinstance(v, (bytes, bytearray)) else v
    return out


def hash_matches(cfg, want, seed=0):
    """user_defined with exactly these parameters and seed, and nothing else that alters it"""
    f = hash_fields(cfg)
    if f.get("action_name") != "user_defined":
        return False
    for k, v in want.items():
        if k == "reverse":
            if bool(f.get(k)) != v:
                return False
        elif f.get(k) != v:
            return False
    return f.get("seed", 0) == seed and f.get("rotate", 0) == 0 and not f.get("msb") and not f.get("extend")


def program_hash(bfgc, name, want, seed=0):
    tbl = bfgc.bfrt_info.table_get(name)
    data = [gc.DataTuple(k, bool_val=v) if isinstance(v, bool) else gc.DataTuple(k, v) for k, v in want.items()]
    data += [gc.DataTuple("seed", seed), gc.DataTuple("rotate", 0), gc.DataTuple("msb", bool_val=False),
             gc.DataTuple("extend", bool_val=False)]
    tbl.default_entry_set(bfgc.target, tbl.make_data(data, "user_defined"))
    for d, _ in tbl.default_entry_get(bfgc.target):
        return d.to_dict()
    return {}
PFX = "ig_ctl.ig_ctl_polka."
LEASE = "ig_ctl.ig_ctl_pot_lease."


def potDec(s, mx):
    """ADR-0006 section 6: unsigned decimal, no sign, no leading zeros"""
    if not (1 <= len(s) <= 10) or (len(s) > 1 and s[0] == "0") or not all("0" <= c <= "9" for c in s):
        return None
    v = int(s)
    return v if v <= mx else None


def potHex(s, n):
    """exactly n bytes of lowercase hex"""
    if len(s) != 2 * n or not all(c in "0123456789abcdef" for c in s):
        return None
    return bytes.fromhex(s)


def potAlg(s):
    b = potHex(s, 1)
    return None if b is None else b[0]


def potArgs(line):
    """the arguments of a pot message; Java ends every line with ' \\n'"""
    return line.rstrip("\r\n ").split(" ")[1:]


class PotState:

    def __init__(self, bfgc, send, idle_s=100):
        self.bfgc = bfgc
        self.send = send
        self.idle_s = idle_s
        self.ready = False
        self.closing = False
        self.lock = threading.Lock()
        self.node = None          # node polynomial confirmed on the switch
        self.seq = 0
        self.ports = {}           # port -> (alg1, alg2), desired
        self.port_slot = {}
        self.ports_on = {}        # port -> nodeid installed with
        self.profs = {}           # (vrf, profile) -> dict
        self.prof_slot = {}
        self.prots = {}           # (vrf, routeid) -> (enforce, slot)
        self.prot_slot = {}       # slots are never reused: old counts never move to a new entry
        self.routes = set()       # (afi, vrf, prefix) installed as potroute
        # ADR-0009 section 3, ownership of a route key: (afi, vrf, prefix) -> "pot" (a potroute),
        # "punt" (the controller's myaddr) or "fallback" (this forwarder's own punt for a
        # refused potroute, which potroute_del removes as it removes the potroute)
        self.owner = {}
        self.refused = 0
        self.last_rx = time.monotonic()
        self.pipes = []
        self.clock_ok = False

    # --- BfRuntime helpers: every error raises

    def _tbl(self, name):
        return self.bfgc.bfrt_info.table_get(name)

    def _key(self, tbl, fields):
        return tbl.make_key([gc.KeyTuple(*f) if len(f) == 2 else gc.KeyTuple(f[0], f[1], prefix_len=f[2]) for f in fields])

    def _data(self, tbl, fields, action):
        return tbl.make_data([gc.DataTuple(k, v) for k, v in fields], action)

    def _write(self, name, key, data, action, modify=None):
        """add, or modify when modify is True; None: add, and modify if it exists"""
        tbl = self._tbl(name)
        k = [self._key(tbl, key)]
        d = [self._data(tbl, data, action)]
        if modify:
            tbl.entry_mod(self.bfgc.target, k, d)
            return
        try:
            tbl.entry_add(self.bfgc.target, k, d)
        except Exception:
            if modify is False:
                raise
            tbl.entry_mod(self.bfgc.target, k, d)

    def _delete(self, name, key):
        tbl = self._tbl(name)
        tbl.entry_del(self.bfgc.target, [self._key(tbl, key)])

    def _annotate(self):
        for v in ("4", "6"):
            self._tbl("ig_ctl.ig_ctl_ipv%s.tbl_ipv%s_fib_lpm" % (v, v)).info.key_field_annotation_add(
                "hdr.ipv%s.dst_addr" % v, "ipv%s" % v)
            for act in ("act_ipv%s_pot_encap_set_nexthop" % v,):
                self._tbl("ig_ctl.ig_ctl_ipv%s.tbl_ipv%s_fib_lpm" % (v, v)).info.data_field_annotation_add(
                    "routeid", "ig_ctl.ig_ctl_ipv%s.%s" % (v, act), "bytes")
        self._tbl(PFX + "tbl_pot_route").info.key_field_annotation_add("hdr.polka.routeid", "bytes")
        self._tbl(PFX + "tbl_pot_prot").info.key_field_annotation_add("hdr.polka.routeid", "bytes")

    # --- startup, lease, shutdown

    def hop_config(self):
        """the configuration of the hop hash, as the switch reports it"""
        tbl = self._tbl(PFX + "hop.algorithm")
        for data, _ in tbl.default_entry_get(self.bfgc.target):
            return data.to_dict()
        return {}

    def hop_confirmed(self, cfg):
        return hash_matches(cfg, CRC32C, POT_HOP_SEED)

    def lease_write(self, value):
        tbl = self._tbl(LEASE + "pot_seq")
        tbl.entry_mod(self.bfgc.target, [tbl.make_key([gc.KeyTuple("$REGISTER_INDEX", 0)])],
                      [tbl.make_data([gc.DataTuple(LEASE + "pot_seq.f1", value)])])

    # --- the lease clock: the packet generator of every pipe

    def _tofino2(self):
        try:
            self._tbl("tf2.pktgen.app_cfg")
            return True
        except Exception:
            return False

    def clock_start(self):
        """a periodic timer application in the generator of every pipe; raises on any
        error or if the switch does not report the configuration back"""
        tbl = self._tbl("device_configuration")
        for data, _ in tbl.default_entry_get(self.bfgc.target):
            self.pipes = list(range(data.to_dict()["num_pipes"]))
        if not self.pipes:
            raise Exception("no pipe reported")
        t2 = self._tofino2()
        local = 6 if t2 else 68      # POT_PKTGEN_PORT in include/cst_cpu_port.p4
        ports = [(p << 7) | local for p in self.pipes]
        app = self._tbl("pktgen.app_cfg")
        akey = [app.make_key([gc.KeyTuple("app_id", POT_PKTGEN_APP)])]
        try:
            app.entry_mod(self.bfgc.target, akey, [app.make_data([gc.DataTuple("app_enable", bool_val=False)])])
        except Exception:
            pass
        pc = self._tbl("pktgen.port_cfg")
        pkeys = [pc.make_key([gc.KeyTuple("dev_port", p)]) for p in ports]
        pc.entry_mod(self.bfgc.target, pkeys,
                     [pc.make_data([gc.DataTuple("pktgen_enable", bool_val=True)]) for _ in ports])
        buf = self._tbl("pktgen.pkt_buffer")
        bkey = [buf.make_key([gc.KeyTuple("pkt_buffer_offset", POT_CLOCK_OFFSET),
                              gc.KeyTuple("pkt_buffer_size", POT_CLOCK_LEN)])]
        buf.entry_mod(self.bfgc.target, bkey, [buf.make_data([gc.DataTuple("buffer", bytearray(POT_CLOCK_LEN))])])
        fields = [gc.DataTuple("timer_nanosec", POT_CLOCK_NS), gc.DataTuple("pkt_len", POT_CLOCK_LEN),
                  gc.DataTuple("pkt_buffer_offset", POT_CLOCK_OFFSET), gc.DataTuple("batch_count_cfg", 0),
                  gc.DataTuple("packets_per_batch_cfg", 0), gc.DataTuple("ipg", 0), gc.DataTuple("ibg", 0),
                  # the ingress port the packets carry; it defaults to 0, a front panel port
                  gc.DataTuple("pipe_local_source_port", local),
                  gc.DataTuple("increment_source_port", bool_val=False),
                  gc.DataTuple("app_enable", bool_val=False)]
        if t2:
            fields.append(gc.DataTuple("assigned_chnl_id", local))
        app.entry_mod(self.bfgc.target, akey, [app.make_data(fields, "trigger_timer_periodic")])
        app.entry_mod(self.bfgc.target, akey, [app.make_data([gc.DataTuple("app_enable", bool_val=True)])])
        for data, _ in app.entry_get(self.bfgc.target, akey, {"from_hw": False}):
            d = data.to_dict()
            if (d.get("action_name") != "trigger_timer_periodic" or not d.get("app_enable")
                    or d.get("timer_nanosec") != POT_CLOCK_NS or d.get("pipe_local_source_port") != local
                    or d.get("increment_source_port")):
                raise Exception("packet generator application reads back as %s" % d)
        for data, key in pc.entry_get(self.bfgc.target, pkeys, {"from_hw": False}):
            d = data.to_dict()
            if not d.get("pktgen_enable"):
                raise Exception("packet generation not enabled on port %s" % key.to_dict())
            print("pot: lease clock port %s:" % key.to_dict()["dev_port"]["value"], d)
        print("pot: lease clock every %d ms on pipes %s, ports %s" % (POT_CLOCK_NS // 1000000, self.pipes, ports))

    def anchors(self):
        """the number each pipe has anchored, read from the switch"""
        tbl = self._tbl(LEASE + "pot_anchor")
        for data, _ in tbl.entry_get(self.bfgc.target, [tbl.make_key([gc.KeyTuple("$REGISTER_INDEX", 0)])],
                                     {"from_hw": True}):
            return list(data.to_dict()[LEASE + "pot_anchor.seq"])
        return []

    def clock_follows(self, seqs, wait):
        """every pipe anchors one of these numbers within wait seconds"""
        end = time.monotonic() + wait
        while True:
            got = self.anchors()
            if len(got) >= len(self.pipes) and all(s in seqs for s in got):
                return True, got
            if time.monotonic() >= end:
                return False, got
            time.sleep(0.1)

    def start(self):
        """fail closed: confirm the CRC-32C, close any old lease, remove leftovers, then lease"""
        try:
            self.lease_write(0)
        except Exception as e:
            print("pot: lease cannot be written, proof of transit disabled:", e)
            return False
        try:
            print("pot: hop hash configuration before programming:", self.hop_config())
            program_hash(self.bfgc, PFX + "hop.algorithm", CRC32C, POT_HOP_SEED)
            cfg = self.hop_config()
        except Exception as e:
            print("pot: hop hash cannot be programmed or read, proof of transit disabled:", e)
            return False
        print("pot: hop hash configuration read back:", cfg)
        if not self.hop_confirmed(cfg):
            print("pot: hop hash is not CRC-32C, proof of transit disabled")
            return False
        try:
            self._annotate()
            for t in ("tbl_pot_port", "tbl_pot_prof", "tbl_pot_route", "tbl_pot_prot"):
                tbl = self._tbl(PFX + t)
                keys = [k for _, k in tbl.entry_get(self.bfgc.target, None, {"from_hw": False}) if k is not None]
                for k in keys:
                    tbl.entry_del(self.bfgc.target, [k])
                if keys:
                    print("pot: removed %d stale entries from %s" % (len(keys), t))
        except Exception as e:
            print("pot: cannot clear stale entries, proof of transit disabled:", e)
            return False
        try:
            self.clock_start()
        except Exception as e:
            print("pot: lease clock (packet generator) cannot be started, proof of transit disabled:", e)
            return False
        # a number the previous session did not use: the anchor sees a change at once
        self.seq = (int(time.time()) & 0x3FFFFFFF) | 1
        try:
            self.renew()
            ok, got = self.clock_follows((self.seq,), POT_CLOCK_WAIT_S)
        except Exception as e:
            print("pot: lease could not be written or read, proof of transit disabled:", e)
            self._close_lease()
            return False
        if not ok:
            print("pot: lease clock does not anchor in every pipe (anchored %s, want %d), proof of transit disabled"
                  % (got, self.seq))
            self._close_lease()
            return False
        print("pot: lease clock anchored in every pipe:", got)
        self.clock_ok = True
        self.ready = True
        threading.Thread(target=self.lease_loop, daemon=True).start()
        threading.Thread(target=self.counter_loop, daemon=True).start()
        threading.Thread(target=self.idle_loop, daemon=True).start()
        print("pot: ready, idle timeout %d s" % self.idle_s)
        return True

    def _close_lease(self):
        try:
            self.lease_write(0)
        except Exception as e:
            print("pot: lease expiry failed:", e)

    def renew(self):
        self.seq = (self.seq % 0xFFFFFFFE) + 1
        self.lease_write(self.seq)

    def lease_loop(self):
        n = 0
        while True:
            time.sleep(POT_REFRESH_S)
            if self.closing:
                return
            prev = self.seq
            try:
                self.renew()
            except Exception as e:
                # the switch is gone or refuses: never continue silently
                print("pot: lease refresh failed, exiting:", e)
                os._exit(1)
            n += 1
            if n % POT_CLOCK_CHECK:
                continue
            # without the clock the dataplane anchors nothing and closes PoT by itself
            # within 3 s; this only reports it
            try:
                ok, got = self.clock_follows((prev, self.seq), 0.5)
            except Exception as e:
                ok, got = False, str(e)
            if ok != self.clock_ok:
                print("pot: lease clock %s (anchored %s, want %d)" %
                      ("running again" if ok else "stopped: proof of transit is closed in the dataplane", got, self.seq))
                self.clock_ok = ok

    def rx(self):
        self.last_rx = time.monotonic()

    def idle_loop(self):
        while True:
            time.sleep(1)
            quiet = time.monotonic() - self.last_rx
            if quiet > self.idle_s:
                print("pot: no line from the control plane for %.0f s (idle timeout %d s)" % (quiet, self.idle_s))
                self.shutdown()
                print("control connection idle, exiting")
                os._exit(0)

    def shutdown(self):
        """the control connection is gone: expire the lease first, then remove every entry; each
        potroute is replaced by a drop on its key, never deleted, so no covering route takes the
        prefix (ADR-0009, refining ADR-0006 section 10)"""
        print("pot: control connection lost, removing proof of transit state")
        self.closing = True
        self.ready = False
        try:
            self.lease_write(0)
        except Exception as e:
            print("pot: lease expiry failed:", e)
        with self.lock:
            for key in list(self.routes):
                try:
                    self._route_drop(*key)
                except Exception:
                    pass
            for port in list(self.ports_on):
                try:
                    self._port_remove(port)
                except Exception:
                    pass
            for key in list(self.profs):
                try:
                    self._prof_remove(key)
                except Exception:
                    pass

    def tokens(self):
        if not self.ready or not self.clock_ok or not POT_VALIDATED:
            return ""
        return " " + POT_VALIDATED

    def state(self, table, op, keys, err):
        keys = [k if k else "-" for k in keys]
        self.send("potstate %s %s %s %s %s %s %s\n" % (table, op, keys[0] if keys else "-",
                                                     keys[1] if len(keys) > 1 else "-",
                                                     keys[2] if len(keys) > 2 else "-",
                                                     keys[3] if len(keys) > 3 else "-",
                                                     "ok" if err is None else "fail " + err))

    def _slot(self, slots, key):
        """a counter slot per entry, never reused in a session; past the counter arrays the
        message is refused"""
        if key in slots:
            return slots[key]
        s = len(slots)
        if s >= (POT_PORT_SLOTS if slots is self.port_slot else POT_PROF_SLOTS):
            raise Exception("no counter slot left")
        slots[key] = s
        return s

    # --- the node polynomial (polkapoly)

    def node_changed(self, poly):
        """the PolKA polynomial is the CRC4EVER node identifier; None: not confirmed"""
        self.node = poly
        if not self.ready:
            return
        with self.lock:
            for port in set(self.ports) | set(self.ports_on):
                try:
                    self._port_sync(port)
                except Exception as e:
                    print("pot: port %s not synchronized, removed:" % port, e)
                    try:
                        self._port_remove(port)
                    except Exception:
                        pass

    # --- potport

    def _port_remove(self, port):
        if port not in self.ports_on:
            return
        self._delete(PFX + "tbl_pot_port", [("ig_md.ingress_id", port)])
        del self.ports_on[port]

    def _port_sync(self, port):
        node = self.node
        if port not in self.ports or node is None:
            self._port_remove(port)
            return
        a1, a2 = self.ports[port]
        self._write(PFX + "tbl_pot_port", [("ig_md.ingress_id", port)],
                    [("alg1", a1), ("alg2", a2), ("nodeid", node), ("slot", self._slot(self.port_slot, port))],
                    PFX + "act_pot_port", modify=port in self.ports_on)
        self.ports_on[port] = node

    def potport(self, mode, a):
        op = a[0] if len(a) > 0 else "-"
        port_s = a[1] if len(a) > 1 else "-"
        err = None
        algs = set()
        if potDec(op, 4294967295) in (None, 0):
            err = "bad-op"
        elif potDec(port_s, 4294967295) is None:
            err = "bad-port"
        elif len(a) != 3:
            err = "bad-count"
        else:
            for t in a[2].split(","):
                v = potAlg(t)
                if v is None or v not in POT_ALGS:
                    err = "bad-alg"
                    break
                algs.add(v)
        if err is None and not self.ready:
            err = "not-ready"
        if err is None:
            port = int(port_s)
            with self.lock:
                old = self.ports.get(port)
                try:
                    if mode == 3:
                        self.ports.pop(port, None)
                    else:
                        self.ports[port] = (1 if 1 in algs else 0, 1 if 2 in algs else 0)
                    self._port_sync(port)
                except Exception as e:
                    err = "dataplane"
                    print("pot: potport failed:", e)
                    if old is None:
                        self.ports.pop(port, None)
                    else:
                        self.ports[port] = old
                    try:
                        self._port_sync(port)
                    except Exception:
                        pass
        self.state("potport", op, [port_s], err)

    # --- potprof, its routeID and the protected routes

    def _prof_write(self, key, modify):
        p = self.profs[key]
        self._write(PFX + "tbl_pot_prof", [("ig_md.vrf", key[0]), ("hdr.pot.profile", key[1])],
                    [("alg", p["alg"]), ("epoch", p["epoch"]), ("enforce", p["enforce"]), ("verifier", p["ver"]),
                     ("slot", self._slot(self.prof_slot, key))], PFX + "act_pot_prof", modify=modify)

    def _route_key(self, key, rid):
        return [("ig_md.vrf", key[0]), ("hdr.pot.profile", key[1]), ("hdr.polka.routeid", bytearray(rid))]

    def _prot_sync(self, vrf, rid):
        """one entry per (vrf, routeID): enforce if any installed profile on it enforces"""
        users = [p for k, p in self.profs.items() if k[0] == vrf and p["rid"] == rid]
        key = (vrf, rid)
        match = [("ig_md.vrf", vrf), ("hdr.polka.routeid", bytearray(rid))]
        if not users:
            if key in self.prots:
                self._delete(PFX + "tbl_pot_prot", match)
                del self.prots[key]
            return
        enforce = 1 if any(p["enforce"] for p in users) else 0
        slot = self._slot(self.prot_slot, key)
        self._write(PFX + "tbl_pot_prot", match, [("enforce", enforce), ("slot", slot)], PFX + "act_pot_prot",
                    modify=key in self.prots)
        self.prots[key] = (enforce, slot)

    def _prof_remove(self, key):
        p = self.profs.pop(key, None)
        if p is None:
            return
        self._delete(PFX + "tbl_pot_prof", [("ig_md.vrf", key[0]), ("hdr.pot.profile", key[1])])
        try:
            self._delete(PFX + "tbl_pot_route", self._route_key(key, p["rid"]))
        finally:
            self._prot_sync(key[0], p["rid"])

    def _keycheck(self, k):
        vrf, prof, alg, epoch = k
        if potDec(vrf, 4294967295) is None:
            return "bad-vrf"
        if potDec(prof, 4294967295) in (None, 0):
            return "bad-profile"
        v = potAlg(alg)
        if v is None:
            return "bad-alg"
        if v not in POT_ALGS:
            return "unsupported-alg"
        if potDec(epoch, 255) is None:
            return "bad-epoch"
        return None

    def potprof(self, mode, a):
        keys = (a + ["-"] * 5)[1:5]
        op = a[0] if a else "-"
        err = None
        if potDec(op, 4294967295) in (None, 0):
            err = "bad-op"
        if err is None:
            err = self._keycheck(a[1:5] if len(a) >= 5 else (a[1:] + [""] * 4)[:4])
        if err is None and (len(a) < 6 or a[5] not in ("enforce", "monitor")):
            err = "bad-policy"
        rid = potHex(a[6], 16) if err is None and len(a) > 6 else None
        if err is None and rid is None:
            err = "bad-routeid"
        ver = potHex(a[7], 4) if err is None and len(a) > 7 else None
        if err is None and ver is None:
            err = "bad-payload"
        if err is None and len(a) != 8:
            err = "bad-count"
        if err is None and not self.ready:
            err = "not-ready"
        if err is None:
            key = (int(a[1]), int(a[2]))
            with self.lock:
                old = self.profs.get(key)
                try:
                    if mode == 3:
                        self._prof_remove(key)
                    else:
                        self.profs[key] = {"alg": potAlg(a[3]), "epoch": int(a[4]),
                                           "enforce": 1 if a[5] == "enforce" else 0,
                                           "rid": rid, "ver": int.from_bytes(ver, "big")}
                        self._prof_write(key, modify=old is not None)
                        if old is not None and old["rid"] != rid:
                            self._delete(PFX + "tbl_pot_route", self._route_key(key, old["rid"]))
                        if old is None or old["rid"] != rid:
                            self._write(PFX + "tbl_pot_route", self._route_key(key, rid), [], PFX + "act_pot_route",
                                        modify=False)
                        if old is not None and old["rid"] != rid:
                            self._prot_sync(key[0], old["rid"])
                        self._prot_sync(key[0], rid)
                except Exception as e:
                    err = "dataplane"
                    print("pot: potprof failed:", e)
                    self._prof_rollback(key, old)
        self.state("potprof", op, keys, err)

    def _prof_rollback(self, key, old):
        # no partial profile: the previous one, or none
        try:
            cur = self.profs.get(key)
            if cur is not None:
                for rid in {cur["rid"]} | ({old["rid"]} if old else set()):
                    try:
                        self._delete(PFX + "tbl_pot_route", self._route_key(key, rid))
                    except Exception:
                        pass
            if old is None:
                self.profs.pop(key, None)
                try:
                    self._delete(PFX + "tbl_pot_prof", [("ig_md.vrf", key[0]), ("hdr.pot.profile", key[1])])
                except Exception:
                    pass
            else:
                self.profs[key] = old
                self._prof_write(key, modify=None)
                self._write(PFX + "tbl_pot_route", self._route_key(key, old["rid"]), [], PFX + "act_pot_route")
            for k in list(self.prots):
                self._prot_sync(*k)
            if old is not None:
                self._prot_sync(key[0], old["rid"])
        except Exception as e:
            print("pot: rollback of profile %s failed, removing it:" % (key,), e)
            try:
                self._prof_remove(key)
            except Exception:
                pass

    # --- potroute4/6: headend

    def _fib_key(self, afi, prefix, vrf):
        addr, mask = prefix.split("/")
        return [("hdr.ipv%s.dst_addr" % afi, addr, int(mask)), ("ig_md.vrf", vrf)]

    def _fib_name(self, afi):
        return "ig_ctl.ig_ctl_ipv%s.tbl_ipv%s_fib_lpm" % (afi, afi)

    def _punt(self, afi, prefix, vrf):
        self._write(self._fib_name(afi), self._fib_key(afi, prefix, vrf), [],
                    "ig_ctl.ig_ctl_ipv%s.act_ipv%s_cpl_set_nexthop" % (afi, afi))

    def _route_delete(self, afi, vrf, prefix):
        try:
            self._delete(self._fib_name(afi), self._fib_key(afi, prefix, vrf))
        except Exception as e:
            print("pot: potroute%s %s delete:" % (afi, prefix), e)
        self.routes.discard((afi, vrf, prefix))
        self.owner.pop((afi, vrf, prefix), None)

    def _route_drop(self, afi, vrf, prefix):
        try:
            self._write(self._fib_name(afi), self._fib_key(afi, prefix, vrf), [],
                        "ig_ctl.ig_ctl_ipv%s.act_ipv%s_fib_discard" % (afi, afi))
            print("pot: potroute%s %s vrf %d replaced by a drop" % (afi, prefix, vrf))
        except Exception as e:
            print("pot: potroute%s %s drop failed:" % (afi, prefix), e)
        self.routes.discard((afi, vrf, prefix))
        self.owner.pop((afi, vrf, prefix), None)

    # route messages that write the key of a potroute (tbl_ipv4/6_fib_lpm), and the field of their vrf
    ROUTE_VRF = {"route": 4, "labroute": 4, "srvroute": 4, "vpnroute": 4, "polroute": 4, "mpolroute": 4,
                 "droproute": 2, "myaddr": 3}

    def _refuse(self, msg, have):
        self.refused += 1
        print("pot: %s on a key holding %s refused, ownership-refused %d" % (msg, have, self.refused))

    def route_message(self, name, mode, splt):
        """ADR-0009 section 3, for the route messages that are not potroute: a delete on a key
        holding a potroute is refused (True: skip the message). The generic writer of rare/ adds
        with entry_add, which fails on a key that exists, and changes with entry_mod: the key's
        owner follows what the switch then holds"""
        kind, afi = name[:-1], name[-1:]
        if (afi not in ("4", "6")) or (kind not in self.ROUTE_VRF) or (mode not in (1, 2, 3)):
            return False
        try:
            key = (afi, int(splt[self.ROUTE_VRF[kind]]), splt[1])
        except (IndexError, ValueError):
            return False
        with self.lock:
            own = self.owner.get(key)
            if mode == 3:
                if own == "pot":
                    self._refuse(name + "_del", "a potroute")
                    return True
                self.owner.pop(key, None)
                return False
            if mode == 1 and own is not None:
                # the add fails on the switch, the entry stays; only a punt over this forwarder's
                # own punt becomes the controller's (the same entry)
                if kind == "myaddr" and own == "fallback":
                    self.owner[key] = "punt"
                return False
            if kind == "myaddr":
                self.owner[key] = "punt"
            else:
                self.owner.pop(key, None)
            self.routes.discard(key)
        return False

    def potroute(self, afi, mode, a):
        table = "potroute" + afi
        op = a[0] if a else "-"
        keys = [a[4] if len(a) > 4 else "-", a[6] if len(a) > 6 else "-", a[7] if len(a) > 7 else "-",
                a[8] if len(a) > 8 else "-"]
        err = None
        pfx_ok = False
        if potDec(op, 4294967295) in (None, 0):
            err = "bad-op"
        if err is None:
            try:
                addr, mask = a[1].split("/")
                socket.inet_pton(socket.AF_INET if afi == "4" else socket.AF_INET6, addr)
                if potDec(mask, 32 if afi == "4" else 128) is None:
                    raise ValueError
                pfx_ok = True
            except Exception:
                err = "bad-prefix"
        if err is None and (len(a) < 3 or potDec(a[2], 4294967295) is None):
            err = "bad-nexthop"
        if err is None:
            err = self._keycheck((a + [""] * 9)[4:5] + (a + [""] * 9)[6:9])
        rid = potHex(a[5], 16) if err is None and len(a) > 5 else None
        if err is None and rid is None:
            err = "bad-routeid"
        if err is None and (len(a) < 10 or a[9] != "static"):
            err = "bad-mode"
        body = potHex(a[10], 4) if err is None and len(a) > 10 else None
        if err is None and body is None:
            err = "bad-payload"
        if err is None and len(a) != 11:
            err = "bad-count"
        if err is None and not self.ready:
            err = "not-ready"
        vrf = potDec(a[4], 4294967295) if len(a) > 4 else None
        with self.lock:
            if err is None and mode == 3 and self.owner.get((afi, vrf, a[1])) == "punt":
                # potroute_del never removes the controller's punt (ADR-0009 section 3)
                self._refuse(table + "_del", "a punt")
                self.state(table, op, keys, "ownership-refused")
                return
            if err is None:
                try:
                    if mode == 3:
                        self._route_delete(afi, vrf, a[1])
                    else:
                        self._write(self._fib_name(afi), self._fib_key(afi, a[1], vrf), [
                            ("routeid", bytearray(rid)), ("nexthop_id", int(a[2])), ("profile", int(a[6])),
                            ("alg", potAlg(a[7])), ("epoch", int(a[8])), ("body", int.from_bytes(body, "big"))],
                            "ig_ctl.ig_ctl_ipv%s.act_ipv%s_pot_encap_set_nexthop" % (afi, afi))
                        self.routes.add((afi, vrf, a[1]))
                        self.owner[(afi, vrf, a[1])] = "pot"
                except Exception as e:
                    err = "dataplane"
                    print("pot: %s failed:" % table, e)
            if err is not None and pfx_ok and vrf is not None:
                # fail closed (ADR-0006 section 4): an addition or change leaves the prefix
                # punted to Java, a deletion removes it; never a less specific route
                try:
                    if mode == 3 and self.owner.get((afi, vrf, a[1])) == "punt":
                        # a refused potroute_del still never removes the controller's punt
                        # (ADR-0009 section 3)
                        self._refuse(table + "_del", "a punt")
                    elif mode == 3:
                        self._route_delete(afi, vrf, a[1])
                    else:
                        self._punt(afi, a[1], vrf)
                        self.routes.discard((afi, vrf, a[1]))
                        self.owner[(afi, vrf, a[1])] = "fallback"
                except Exception as e:
                    print("pot: %s fallback failed:" % table, e)
        self.state(table, op, keys, err)

    # --- counters

    def _read(self, name, indexes):
        tbl = self._tbl(PFX + name)
        if not indexes:
            return {}
        keys = [tbl.make_key([gc.KeyTuple("$COUNTER_INDEX", i)]) for i in indexes]
        res = {}
        for data, key in tbl.entry_get(self.bfgc.target, keys, {"from_hw": True}):
            res[key.to_dict()["$COUNTER_INDEX"]["value"]] = data.to_dict()["$COUNTER_SPEC_PKTS"]
        return res

    def counter_loop(self):
        while True:
            time.sleep(POT_COUNTERS_S)
            if not self.ready:
                continue
            try:
                with self.lock:
                    ports = [(p, self._slot(self.port_slot, p)) for p in sorted(self.ports)]
                    profs = [(k, self._slot(self.prof_slot, k), self.prots.get((k[0], self.profs[k]["rid"])))
                             for k in sorted(self.profs)]
                port_c = self._read("pot_port_stats", [s * 8 + i for _, s in ports for i in range(5)])
                prof_c = self._read("pot_prof_stats", [s * 8 + i for _, s, _ in profs for i in range(5)])
                prot_c = self._read("pot_prot_stats", sorted({pr[1] for _, _, pr in profs if pr}))
                lines = []
                for port, s in ports:
                    lines.append("potport_cnt %d %s\n" % (port, " ".join(str(port_c.get(s * 8 + i, 0)) for i in range(5))))
                for key, s, prot in profs:
                    missing = prot_c.get(prot[1], 0) if prot else 0
                    lines.append("potprof_cnt %d %d %s %d 0\n" % (key[0], key[1],
                                                                 " ".join(str(prof_c.get(s * 8 + i, 0)) for i in range(5)), missing))
                for l in lines:
                    self.send(l)
            except Exception as e:
                print("pot: counter read failed:", e)
