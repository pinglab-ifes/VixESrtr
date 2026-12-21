-- VixESrtr potHeader.java, offsets relative to the outer EtherType's end.
local pot = Proto("pot", "Proof of Transit (PoT)")
local algorithms = {
    [1]="CRC4EVER CRC-32C", [2]="CRC4EVER CRC-32C route-bound",
    [0x10]="Shamir M31", [0x20]="PathSec HalfSipHash",
    [0x21]="PathSec SipHash", [0x22]="PathSec HMAC", [0x2f]="PathSec CRC32"
}
local sizes = {[1]=4, [2]=4, [0x10]=8, [0x20]=12, [0x21]=16, [0x22]=16, [0x2f]=8}
local inner = {[0x0800]="IPv4", [0x86dd]="IPv6", [0x8847]="MPLS unicast"}
local f = pot.fields
f.polka_version = ProtoField.uint8("pot.polka_version", "PolKA version", base.DEC, {[0]="Unicast"})
f.ttl = ProtoField.uint8("pot.ttl", "PolKA time to live")
f.inner_type = ProtoField.uint16("pot.inner_type", "Inner EtherType", base.HEX, inner)
f.route_id = ProtoField.bytes("pot.route_id", "PolKA route ID")
f.version = ProtoField.uint8("pot.version", "PoT version", base.DEC, nil, 0xf0)
f.flags = ProtoField.uint8("pot.flags", "Reserved flags", base.HEX, nil, 0x0f)
for i=0,3 do
    f["reserved"..i] = ProtoField.bool("pot.reserved"..i, "Reserved bit "..i, 8, nil, 2^i)
end
f.algorithm = ProtoField.uint8("pot.algorithm", "Algorithm", base.HEX, algorithms)
f.body_length = ProtoField.uint8("pot.body_length", "Body length (bytes)")
f.epoch = ProtoField.uint8("pot.epoch", "Profile epoch")
f.profile_id = ProtoField.uint32("pot.profile_id", "Profile ID", base.DEC)
f.body = ProtoField.bytes("pot.body", "Algorithm body")
f.proof = ProtoField.uint32("pot.proof", "Accumulated CRC4EVER proof", base.HEX)

local malformed = ProtoExpert.new("pot.malformed", "Malformed PoT header", expert.group.MALFORMED, expert.severity.ERROR)
local short = ProtoExpert.new("pot.truncated", "Incomplete PoT header", expert.group.MALFORMED, expert.severity.WARN)
local unsupported = ProtoExpert.new("pot.unsupported", "Unsupported PoT encoding", expert.group.UNDECODED, expert.severity.WARN)
pot.experts = {malformed, short, unsupported}
local types = DissectorTable.get("ethertype")
local data = Dissector.get("data")

function pot.dissector(buf, pinfo, tree)
    local n = buf:len()
    local root = tree:add(pot, buf(0, math.min(n,28)))
    pinfo.cols.protocol = "PoT"
    local function stop(kind, reason)
        root:add_proto_expert_info(kind, reason)
        pinfo.cols.info:append(" [PoT: "..reason.."]")
    end
    if n < 28 then return stop(short, "Need 28 bytes for PolKA and PoT") end
    local path = root:add(buf(0,20), "PolKA forwarding header")
    path:add(f.polka_version, buf(0,1))
    path:add(f.ttl, buf(1,1))
    path:add(f.inner_type, buf(2,2))
    path:add(f.route_id, buf(4,16))
    local common = root:add(buf(20,8), "PoT common header")
    common:add(f.version, buf(20,1))
    local flags = common:add(f.flags, buf(20,1))
    for i=0,3 do flags:add(f["reserved"..i], buf(20,1)) end
    common:add(f.algorithm, buf(21,1))
    common:add(f.body_length, buf(22,1))
    common:add(f.epoch, buf(23,1))
    common:add(f.profile_id, buf(24,4))

    local vf, alg, len = buf(20,1):uint(), buf(21,1):uint(), buf(22,1):uint()
    local profile = buf(24,4):uint()
    if buf(0,1):uint() ~= 0 then return stop(malformed, "Expected unicast PolKA") end
    if math.floor(vf/16) ~= 1 then return stop(unsupported, "Expected PoT v1") end
    if vf%16 ~= 0 then return stop(malformed, "Reserved flags set") end
    if not sizes[alg] then return stop(unsupported, "Unknown algorithm") end
    if len ~= sizes[alg] then return stop(malformed, "Incorrect body length") end
    if profile == 0 then return stop(malformed, "Zero profile ID") end
    local offset = 28 + len
    root:set_len(math.min(n,offset))
    if n < offset then return stop(short, "Incomplete algorithm body") end
    local body = root:add(f.body, buf(28,len))
    if alg == 1 or alg == 2 then
        body:add(f.proof, buf(28,4))
    else
        body:append_text(" (opaque, codec only)")
    end
    local et = buf(2,2):uint()
    if n > offset then
        local child = inner[et] and types:get_dissector(et)
        local payload = buf(offset):tvb()
        if child then child:call(payload,pinfo,tree) else data:call(payload,pinfo,tree) end
    end
    pinfo.cols.info:append(string.format(" [PoT profile %u alg 0x%02x TTL %d]", profile, alg, buf(1,1):uint()))
end

types:add(0x88b5, pot)
