#!/usr/bin/env python3
"""Decode PolKA (0x8842) and proof of transit (0x88B5) frames in a pcap file.

usage: potdump.py [--write OUT.pcap] [--max N] FILE.pcap

Prints one line per PolKA or PoT frame: time offset, MAC addresses, TTL, inner
protocol, routeID and, for PoT, version/flags, algorithm, body length, epoch,
profile and body (ADR-0001 layout).  Other frames are counted, not printed.
With --write, the PolKA and PoT frames are also written to OUT.pcap, which
keeps evidence files small.
"""
import struct
import sys

ALGS = {0x01: "crc4ever-crc32c", 0x02: "crc4ever-crc32c-rb", 0x10: "shamir-m31",
        0x20: "pathsec-hsip", 0x21: "pathsec-sip", 0x22: "pathsec-hmac", 0x2f: "pathsec-crc32-repro"}


def frames(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic == 0xa1b2c3d4:
            end = "<"
        elif magic == 0xd4c3b2a1:
            end = ">"
        else:
            raise SystemExit("%s: not a pcap file" % path)
        yield ("header", hdr)
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, usec, incl, orig = struct.unpack(end + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield (sec + usec / 1e6, rec + data)


def decode(buf):
    if len(buf) < 14:
        return None
    typ = struct.unpack(">H", buf[12:14])[0]
    if typ not in (0x8842, 0x88b5):
        return None
    mac = "%s > %s" % (buf[6:12].hex(), buf[0:6].hex())
    p = buf[14:]
    if len(p) < 20:
        return "%s type=%04x truncated polka (%d bytes)" % (mac, typ, len(p))
    ver, ttl, proto = p[0], p[1], struct.unpack(">H", p[2:4])[0]
    s = "%s type=%04x polka ver=%d ttl=%d proto=%04x route=%s" % (mac, typ, ver, ttl, proto, p[4:20].hex())
    if typ == 0x8842:
        return s
    q = p[20:]
    if len(q) < 8:
        return s + " pot truncated (%d bytes)" % len(q)
    vf, alg, blen, epoch = q[0], q[1], q[2], q[3]
    prof = struct.unpack(">I", q[4:8])[0]
    body = q[8:8 + blen]
    return s + " pot ver=%d flags=%x alg=%02x(%s) len=%d epoch=%d profile=%d body=%s" % (
        vf >> 4, vf & 0xf, alg, ALGS.get(alg, "unknown"), blen, epoch, prof, body.hex())


def main(argv):
    out = None
    limit = 0
    files = []
    i = 0
    while i < len(argv):
        if argv[i] == "--write":
            out = argv[i + 1]
            i += 2
            continue
        if argv[i] == "--max":
            limit = int(argv[i + 1])
            i += 2
            continue
        files.append(argv[i])
        i += 1
    if len(files) != 1:
        print(__doc__)
        return 2
    w = open(out, "wb") if out else None
    first = None
    shown = 0
    other = 0
    kept = 0
    for (t, raw) in frames(files[0]):
        if t == "header":
            if w:
                w.write(raw)
            continue
        txt = decode(raw[16:])
        if txt is None:
            other += 1
            continue
        kept += 1
        if w:
            w.write(raw)
        if first is None:
            first = t
        if limit and shown >= limit:
            continue
        shown += 1
        print("%9.3f %s" % (t - first, txt))
    if w:
        w.close()
    print("# %d polka/pot frames, %d other frames%s" % (kept, other, (", written to " + out) if out else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
