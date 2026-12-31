#!/usr/bin/env python3
"""Test dataplane for the PoT Common Message API (ADR-0006).

It speaks the p4lang hello like p4udp, announces pot-v1 and the PoT tokens,
forwards nothing, and answers the PoT messages so the Java side can be tested
end to end before any real dataplane implements them. Its own validation of
the messages is independent of the Java encoder.

usage (the arguments of p4udp): potmockdp.py <addr> <port> <cpuport> <laddr> <raddr> <lport> <rport> ...

Behaviour by profile id (potprof, potkey, potroute):
  9xx  answer fail table-full
  8xx  never answer
  7xx  answer ok twice: the second answer is stale and must change nothing
  6xx  answer with another epoch (mismatch)
  666  answer ok, then close the connection, reconnect and announce the
       tokens without pot-verify (capability withdrawal)
  else answer ok
potport is always answered ok.
"""
import re
import socket
import sys
import time

TOKENS = "packout punting route mpls polka pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb"
DEC = re.compile(r"^(0|[1-9][0-9]{0,9})$")
HEX = re.compile(r"^[0-9a-f]+$")
PAYLOAD = {("01", "potprof"): 4, ("02", "potprof"): 4, ("01", "potroute"): 4, ("02", "potroute"): 4,
           ("01", "potkey"): None, ("02", "potkey"): None}


def log(s):
    print("potmock: " + s, flush=True)


def dec(s, mx):
    return DEC.match(s) is not None and int(s) <= mx


def check_prof(w):
    """potprof args: op vrf profile alg epoch policy routeid payload"""
    if len(w) != 8:
        return "bad-count"
    if not dec(w[0], 0xFFFFFFFF) or int(w[0]) < 1:
        return "bad-op"
    if not dec(w[1], 0xFFFFFFFF):
        return "bad-vrf"
    if not dec(w[2], 0xFFFFFFFF) or int(w[2]) < 1:
        return "bad-profile"
    if (w[3], "potprof") not in PAYLOAD:
        return "bad-alg"
    if not dec(w[4], 255):
        return "bad-epoch"
    if w[5] not in ("monitor", "enforce"):
        return "bad-policy"
    if len(w[6]) != 32 or not HEX.match(w[6]):
        return "bad-routeid"
    n = PAYLOAD[(w[3], "potprof")]
    if len(w[7]) != n * 2 or not HEX.match(w[7]):
        return "bad-payload"
    return None


def check_port(w):
    """potport args: op port alg[,alg]"""
    if len(w) != 3:
        return "bad-count"
    if not dec(w[0], 0xFFFFFFFF) or int(w[0]) < 1:
        return "bad-op"
    if not dec(w[1], 0xFFFFFFFF):
        return "bad-port"
    for a in w[2].split(","):
        if len(a) != 2 or not HEX.match(a):
            return "bad-alg"
    return None


def session(addr, port, nports, cpuport, tokens):
    s = socket.create_connection((addr, port))
    f = s.makefile("rw", newline="")
    f.write("platform potmock/1\r\n")
    f.write("capabilities %s\r\n" % tokens)
    for i in range(nports):
        f.write("portname %d mockport%d\r\n" % (i, i))
    f.write("cpuport %d\r\n" % cpuport)
    f.write("dynrange 128 1073741823\r\nvrfrange 1 1073741823\r\nneirange 4096 1073741823\r\nnomore\r\n")
    for i in range(nports):
        f.write("state %d 1\r\n" % i)
    f.flush()
    log("connected, capabilities: " + tokens)
    while True:
        line = f.readline()
        if not line:
            log("connection closed by the controller")
            return False
        line = line.strip()
        w = line.split(" ")
        cmd = w[0]
        if not cmd.startswith("pot"):
            continue
        log("rx " + line)
        table, _, act = cmd.partition("_")
        args = w[1:]
        if table == "potport":
            err = check_port(args)
            port = args[1] if len(args) > 1 else "0"
            op = args[0] if args else "0"
            ans = "potstate potport %s %s - - - %s" % (op, port, "ok" if err is None else "fail " + err)
            f.write(ans + "\r\n")
            f.flush()
            log("tx " + ans)
            continue
        if table != "potprof":
            continue
        err = check_prof(args)
        if err is not None:
            if args and dec(args[0], 0xFFFFFFFF) and len(args) >= 5:
                ans = "potstate potprof %s %s %s %s %s fail %s" % (args[0], args[1], args[2], args[3], args[4], err)
                f.write(ans + "\r\n")
                f.flush()
                log("tx " + ans)
            continue
        op, vrf, prof, alg, epoch = args[0], args[1], args[2], args[3], args[4]
        pid = int(prof)
        key = "%s %s %s %s" % (vrf, prof, alg, epoch)
        if 800 <= pid <= 899:
            log("silent for profile %s" % prof)
            continue
        if 700 <= pid <= 799:
            ans = "potstate potprof %s %s ok" % (op, key)
            f.write(ans + "\r\n")
            log("tx " + ans)
        elif 600 <= pid <= 699 and pid != 666:
            ans = "potstate potprof %s %s %s %s %d ok" % (op, vrf, prof, alg, (int(epoch) + 1) % 256)
        elif 900 <= pid <= 999:
            ans = "potstate potprof %s %s fail table-full" % (op, key)
        else:
            ans = "potstate potprof %s %s ok" % (op, key)
        f.write(ans + "\r\n")
        f.flush()
        log("tx " + ans)
        if pid == 666 and act != "del":
            time.sleep(1)
            log("closing the connection for profile 666")
            s.close()
            return True


def main(argv):
    if len(argv) < 7:
        print(__doc__)
        return 2
    addr, port, cpuport = argv[1], int(argv[2]), int(argv[3])
    nports = (len(argv) - 6) // 2
    tokens = TOKENS
    while True:
        try:
            again = session(addr, port, nports, cpuport, tokens)
        except OSError as e:
            log("connection error: %s" % e)
            again = True
        if not again:
            return 0
        tokens = " ".join(t for t in TOKENS.split() if t != "pot-verify")
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
