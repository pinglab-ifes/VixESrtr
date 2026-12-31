"""Run from any directory with Python 3 and Lua-enabled tshark on PATH."""
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / "captures"
CASES = CAP / "cases.pcap"


def fixture():
    vectors = ROOT.parents[2] / "misc/forward/pot_vectors_crc4ever.txt"
    frames = []
    for line in vectors.read_text().splitlines():
        if line.startswith("vector ") and " role=headend " in line:
            out = dict(pair.split("=", 1) for pair in line.split()[2:])["out"]
            frames.append(bytes.fromhex("020000000001020000000002" + out))
    assert len(frames) == 6
    first = frames[0]
    for offset, value in [(0, 1), (20, 17), (22, 5), (27, 0), (20, 32), (21, 255)]:
        packet = bytearray(first)
        packet[14 + offset] = value
        frames.append(packet)
    for alg, length in [(16, 8), (32, 12), (33, 16), (34, 16), (47, 8)]:
        frames.append(first[:35] + bytes([alg, length]) + first[37:42]
                      + bytes(length) + first[46:])
    frames.extend(first[:14+i] for i in range(1, 32))
    result = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames):
        result.extend(struct.pack("<IIII", i, 0, len(frame), max(len(first), len(frame))))
        result.extend(frame)
    return result


def matches(path, expression):
    proc = subprocess.run(["tshark", "-n", "-X", "lua_script:" + str(ROOT / "pot.lua"),
                           "-r", str(path), "-Y", expression, "-T", "fields", "-e",
                           "frame.number"], capture_output=True, text=True, check=True)
    assert "Lua Error" not in proc.stderr, proc.stderr
    return set(map(int, proc.stdout.split()))


if "--generate" in sys.argv:
    CASES.write_bytes(fixture())
assert CASES.read_bytes() == fixture()
for path in CAP.glob("*.pcap"):
    assert not matches(path, '_ws.expert.message contains "Lua Error"')
    assert not matches(path, "pot && eth.type != 0x88b5")
real = CAP / "mpls-polkapot07-r4-eth1.pcap"
assert matches(real, "eth.type == 0x8842 && !pot")
assert matches(real, "frame.number == 1 && pot.ttl == 253 && pot.profile_id == 101"
               " && pot.proof == 0x9944875d && pot.body == 99:44:87:5d && icmp.type == 8"
               " && pot.version == 1 && pot.flags == 0 && pot.body_length == 4"
               " && pot.route_id == 00:00:00:00:00:00:00:00:00:00:40:03:ff:f0:40:1c")
assert matches(real, "pot.algorithm == 2 && pot.proof == 0xcbd92ecd")
for node in (1, 2, 3):
    path = next(CAP.glob(f"*08-rerun-r{node}-*.pcap"))
    condition = "pot.ttl == 255 && pot.proof == 0" if node == 1 else (
        "pot.ttl == 254 && pot.proof == 0xe7d5e38f")
    assert matches(path, condition)
for expression, expected in {
    "pot.proof": range(1, 7),
    "pot.profile_id == 4294967295 && pot.epoch == 255 && mpls": [3, 6],
    "pot && icmpv6": [2, 5],
    "pot.malformed": range(7, 11),
    "pot.reserved0 == 1": [8],
    "pot.unsupported": [11, 12],
    "pot.body && !pot.proof && icmp": range(13, 18),
    "pot.truncated": range(18, 49),
    "(pot.malformed || pot.unsupported || pot.truncated) && ip": [],
}.items():
    actual = matches(CASES, expression)
    assert actual == set(expected), (expression, actual)
print("PoT regression checks passed")
