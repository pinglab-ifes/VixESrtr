#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "utils.h"
#include "types.h"
#include "p4xdp_tab.h"



struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 2);
} cpu_port SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct port_res);
    __uint(max_entries, maxPorts);
} tx_ports SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct port_res);
    __uint(max_entries, maxPorts);
} rx_ports SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct vrfp_res);
    __uint(max_entries, maxPorts);
} vrf_port SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct neigh_res);
    __uint(max_entries, 512);
} neighs SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct route4_key);
    __type(value, struct routes_res);
    __uint(max_entries, 2048);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} routes4 SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct route6_key);
    __type(value, struct routes_res);
    __uint(max_entries, 2048);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} routes6 SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct label_res);
    __uint(max_entries, 1024);
} labels SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct bundle_res);
    __uint(max_entries, 256);
} bundles SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct vlan_key);
    __type(value, __u32);
    __uint(max_entries, 512);
} vlan_in SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct vlan_res);
    __uint(max_entries, 512);
} vlan_out SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct pppoe_key);
    __type(value, __u32);
    __uint(max_entries, 128);
} pppoes SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct bridge_key);
    __type(value, struct bridge_res);
    __uint(max_entries, 1024);
} bridges SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct tunnel4_key);
    __type(value, struct tunnel_res);
    __uint(max_entries, 128);
} tunnels4 SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct tunnel6_key);
    __type(value, struct tunnel_res);
    __uint(max_entries, 128);
} tunnels6 SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct nsh_key);
    __type(value, struct nsh_res);
    __uint(max_entries, 512);
} nshs SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct polpol_res);
    __uint(max_entries, 512);
} polpols SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct polidx_key);
    __type(value, struct polidx_res);
    __uint(max_entries, 512);
} polidxs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct potport_res);
    __uint(max_entries, maxPorts);
} potports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct potprof_key);
    __type(value, struct potprof_res);
    __uint(max_entries, potMaxProfs);
} potprofs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct potprot_key);
    __type(value, struct potprot_res);
    __uint(max_entries, potMaxProfs);
} potprots SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct polidx_key);
    __type(value, struct polidx_res);
    __uint(max_entries, maxMpolka);
} mpolidxs SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct mpolka_tab);
    __uint(max_entries, 1);
} mpolka_tabs SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct mpolka_seq);
    __uint(max_entries, maxPorts + 1);
} mpolka_seqs SEC(".maps");


// broadcast group: one entry per mpolka neighbor plus the cpu port
struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __type(key, __u32);
    __type(value, struct bpf_devmap_val);
    __uint(max_entries, maxMpolka + 1);
} mpolka_devs SEC(".maps");


// all the ports plus the cpu port
// the kernel keeps one egress program per device in a napi poll,
// so the ordinary redirects must use the same one as the mpolka copies
struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __type(key, __u32);
    __type(value, struct bpf_devmap_val);
    __uint(max_entries, maxPorts + 1);
} tx_devs SEC(".maps");




#define revalidatePacket(size)                                      \
    bufE = (__u8*)(__u64)ctx->data_end;                             \
    bufD = (__u8*)(__u64)ctx->data;                                 \
    if (((__u64)bufD + (__u64)size) > (__u64)bufE) goto drop;



// proof of transit (ADR-0006), the same order of checks as the java reference and the c engine

// crc-32c (castagnoli, reflected 0x82f63b78) table, the c engine's potCrcTab: constant data, so
// the verifier sees one bounded load per byte and no branch
static const __u32 potCrcTab[256] = {
    0x00000000, 0xf26b8303, 0xe13b70f7, 0x1350f3f4, 0xc79a971f, 0x35f1141c,
    0x26a1e7e8, 0xd4ca64eb, 0x8ad958cf, 0x78b2dbcc, 0x6be22838, 0x9989ab3b,
    0x4d43cfd0, 0xbf284cd3, 0xac78bf27, 0x5e133c24, 0x105ec76f, 0xe235446c,
    0xf165b798, 0x030e349b, 0xd7c45070, 0x25afd373, 0x36ff2087, 0xc494a384,
    0x9a879fa0, 0x68ec1ca3, 0x7bbcef57, 0x89d76c54, 0x5d1d08bf, 0xaf768bbc,
    0xbc267848, 0x4e4dfb4b, 0x20bd8ede, 0xd2d60ddd, 0xc186fe29, 0x33ed7d2a,
    0xe72719c1, 0x154c9ac2, 0x061c6936, 0xf477ea35, 0xaa64d611, 0x580f5512,
    0x4b5fa6e6, 0xb93425e5, 0x6dfe410e, 0x9f95c20d, 0x8cc531f9, 0x7eaeb2fa,
    0x30e349b1, 0xc288cab2, 0xd1d83946, 0x23b3ba45, 0xf779deae, 0x05125dad,
    0x1642ae59, 0xe4292d5a, 0xba3a117e, 0x4851927d, 0x5b016189, 0xa96ae28a,
    0x7da08661, 0x8fcb0562, 0x9c9bf696, 0x6ef07595, 0x417b1dbc, 0xb3109ebf,
    0xa0406d4b, 0x522bee48, 0x86e18aa3, 0x748a09a0, 0x67dafa54, 0x95b17957,
    0xcba24573, 0x39c9c670, 0x2a993584, 0xd8f2b687, 0x0c38d26c, 0xfe53516f,
    0xed03a29b, 0x1f682198, 0x5125dad3, 0xa34e59d0, 0xb01eaa24, 0x42752927,
    0x96bf4dcc, 0x64d4cecf, 0x77843d3b, 0x85efbe38, 0xdbfc821c, 0x2997011f,
    0x3ac7f2eb, 0xc8ac71e8, 0x1c661503, 0xee0d9600, 0xfd5d65f4, 0x0f36e6f7,
    0x61c69362, 0x93ad1061, 0x80fde395, 0x72966096, 0xa65c047d, 0x5437877e,
    0x4767748a, 0xb50cf789, 0xeb1fcbad, 0x197448ae, 0x0a24bb5a, 0xf84f3859,
    0x2c855cb2, 0xdeeedfb1, 0xcdbe2c45, 0x3fd5af46, 0x7198540d, 0x83f3d70e,
    0x90a324fa, 0x62c8a7f9, 0xb602c312, 0x44694011, 0x5739b3e5, 0xa55230e6,
    0xfb410cc2, 0x092a8fc1, 0x1a7a7c35, 0xe811ff36, 0x3cdb9bdd, 0xceb018de,
    0xdde0eb2a, 0x2f8b6829, 0x82f63b78, 0x709db87b, 0x63cd4b8f, 0x91a6c88c,
    0x456cac67, 0xb7072f64, 0xa457dc90, 0x563c5f93, 0x082f63b7, 0xfa44e0b4,
    0xe9141340, 0x1b7f9043, 0xcfb5f4a8, 0x3dde77ab, 0x2e8e845f, 0xdce5075c,
    0x92a8fc17, 0x60c37f14, 0x73938ce0, 0x81f80fe3, 0x55326b08, 0xa759e80b,
    0xb4091bff, 0x466298fc, 0x1871a4d8, 0xea1a27db, 0xf94ad42f, 0x0b21572c,
    0xdfeb33c7, 0x2d80b0c4, 0x3ed04330, 0xccbbc033, 0xa24bb5a6, 0x502036a5,
    0x4370c551, 0xb11b4652, 0x65d122b9, 0x97baa1ba, 0x84ea524e, 0x7681d14d,
    0x2892ed69, 0xdaf96e6a, 0xc9a99d9e, 0x3bc21e9d, 0xef087a76, 0x1d63f975,
    0x0e330a81, 0xfc588982, 0xb21572c9, 0x407ef1ca, 0x532e023e, 0xa145813d,
    0x758fe5d6, 0x87e466d5, 0x94b49521, 0x66df1622, 0x38cc2a06, 0xcaa7a905,
    0xd9f75af1, 0x2b9cd9f2, 0xff56bd19, 0x0d3d3e1a, 0x1e6dcdee, 0xec064eed,
    0xc38d26c4, 0x31e6a5c7, 0x22b65633, 0xd0ddd530, 0x0417b1db, 0xf67c32d8,
    0xe52cc12c, 0x1747422f, 0x49547e0b, 0xbb3ffd08, 0xa86f0efc, 0x5a048dff,
    0x8ecee914, 0x7ca56a17, 0x6ff599e3, 0x9d9e1ae0, 0xd3d3e1ab, 0x21b862a8,
    0x32e8915c, 0xc083125f, 0x144976b4, 0xe622f5b7, 0xf5720643, 0x07198540,
    0x590ab964, 0xab613a67, 0xb831c993, 0x4a5a4a90, 0x9e902e7b, 0x6cfbad78,
    0x7fab5e8c, 0x8dc0dd8f, 0xe330a81a, 0x115b2b19, 0x020bd8ed, 0xf0605bee,
    0x24aa3f05, 0xd6c1bc06, 0xc5914ff2, 0x37faccf1, 0x69e9f0d5, 0x9b8273d6,
    0x88d28022, 0x7ab90321, 0xae7367ca, 0x5c18e4c9, 0x4f48173d, 0xbd23943e,
    0xf36e6f75, 0x0105ec76, 0x12551f82, 0xe03e9c81, 0x34f4f86a, 0xc69f7b69,
    0xd5cf889d, 0x27a40b9e, 0x79b737ba, 0x8bdcb4b9, 0x988c474d, 0x6ae7c44e,
    0xbe2da0a5, 0x4c4623a6, 0x5f16d052, 0xad7d5351,
};

// one byte into a crc-32c
#define potCrcByte(crc, val)                                        \
    crc = potCrcTab[(crc ^ (val)) & 0xff] ^ (crc >> 8);

// crc4ever hop: crc-32c(nodeid(4) next(2) prev(4)), big endian
static __always_inline __u32 potHop(__u32 prev, __u32 node, __u32 next) {
    __u32 crc = 0xffffffff;
    potCrcByte(crc, node >> 24);
    potCrcByte(crc, node >> 16);
    potCrcByte(crc, node >> 8);
    potCrcByte(crc, node);
    potCrcByte(crc, next >> 8);
    potCrcByte(crc, next);
    potCrcByte(crc, prev >> 24);
    potCrcByte(crc, prev >> 16);
    potCrcByte(crc, prev >> 8);
    potCrcByte(crc, prev);
    return crc ^ 0xffffffff;
}

// body length of an algorithm id, -1 if unknown (ADR-0001)
static __always_inline int potBodyLen(__u32 alg) {
    switch (alg) {
    case 0x01:
    case 0x02:
        return 4;
    case 0x10:
    case 0x2f:
        return 8;
    case 0x20:
        return 12;
    case 0x21:
    case 0x22:
        return 16;
    default:
        return -1;
    }
}

// algorithms this program implements
static __always_inline int potImplemented(__u32 alg) {
    return (alg == 0x01) || (alg == 0x02);
}




#define update_chksum(ofs, val)                                     \
    tmp = get16lsb(bufD, ofs);                                      \
    tmp -= val;                                                     \
    tmp = (tmp & 0xffff) + (tmp >> 16);                             \
    put16lsb(bufD, ofs, tmp);



#define doRouted(res, proto)                                        \
    res->pack++;                                                    \
    res->byte += bufE - bufD;                                       \
    switch (res->cmd) {                                             \
    case 1:                                                         \
        neik = res->nexthop;                                        \
        goto ethtyp_tx;                                             \
    case 2:                                                         \
        break;                                                      \
    case 3:                                                         \
        bufP -= 4;                                                  \
        tmp = (res->label1 << 12) | 0x100 | ttl;                    \
        put32msb(bufD, bufP, tmp);                                  \
        ethtyp = ETHERTYPE_MPLS_UCAST;                              \
        neik = res->nexthop;                                        \
        goto ethtyp_tx;                                             \
    case 4:                                                         \
        bufP -= 4;                                                  \
        tmp = (res->label2 << 12) | 0x100 | ttl;                    \
        put32msb(bufD, bufP, tmp);                                  \
        bufP -= 4;                                                  \
        tmp = (res->label1 << 12) | ttl;                            \
        put32msb(bufD, bufP, tmp);                                  \
        ethtyp = ETHERTYPE_MPLS_UCAST;                              \
        neik = res->nexthop;                                        \
        goto ethtyp_tx;                                             \
    case 5:                                                         \
        goto drop;                                                  \
    case 6:                                                         \
        bufP -= 3 * sizeof(macaddr);                                \
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;         \
        bufP = 3 * sizeof(macaddr);                                 \
        revalidatePacket(3 * sizeof(macaddr));                      \
        bufP -= 20;                                                 \
        bufD[bufP + 0] = res->label1;                               \
        bufD[bufP + 1] = ttl;                                       \
        put16msb(bufD, bufP + 2, ethtyp);                           \
        __builtin_memcpy(&bufD[bufP + 4], res->srv, 16);            \
        neik = res->nexthop;                                        \
        ethtyp = ETHERTYPE_POLKA;                                   \
        goto ethtyp_tx;                                             \
    case 11:                                                        \
        /* polka, then the pot common header and the crc4ever body */ \
        bufP -= 4 * sizeof(macaddr);                                \
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;         \
        bufP = 4 * sizeof(macaddr);                                 \
        revalidatePacket(4 * sizeof(macaddr));                      \
        bufP -= 32;                                                 \
        bufD[bufP + 0] = 0;                                         \
        bufD[bufP + 1] = ttl;                                       \
        put16msb(bufD, bufP + 2, ethtyp);                           \
        __builtin_memcpy(&bufD[bufP + 4], res->srv, 16);            \
        bufD[bufP + 20] = 0x10;                                     \
        bufD[bufP + 21] = res->potAlg;                              \
        bufD[bufP + 22] = 4;                                        \
        bufD[bufP + 23] = res->potEpoch;                            \
        tmp = res->potProf;                                         \
        put32msb(bufD, bufP + 24, tmp);                             \
        __builtin_memcpy(&bufD[bufP + 28], res->potBody, 4);        \
        neik = res->nexthop;                                        \
        ethtyp = ETHERTYPE_POLKA_POT;                               \
        goto ethtyp_tx;                                             \
    case 7:                                                         \
        bufP -= sizeof(macaddr) + 60;                               \
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;         \
        bufP = sizeof(macaddr) + 60;                                \
        revalidatePacket(bufP);                                     \
        putIpv6header(proto, res->srv, res->srv);                   \
        neik = res->nexthop;                                        \
        goto nethtyp_tx;                                            \
    case 8:                                                         \
        put16msb(bufD, bufP - 2, ethtyp);                           \
        if (bpf_xdp_adjust_head(ctx, bufP - sizeof(macaddr) - 2) != 0) goto drop;   \
        vrfn = res->label1;                                         \
        continue;                                                   \
    case 9:                                                         \
        put16msb(bufD, bufP - 2, ethtyp);                           \
        if (bpf_xdp_adjust_head(ctx, bufP - sizeof(macaddr) - 2) != 0) goto drop;   \
        vrfn = -res->label1;                                        \
        continue;                                                   \
    case 10:                                                        \
        bufP += 40;                                                 \
        revalidatePacket(bufP + 14);                                \
        __builtin_memcpy(&macaddr[0], &bufD[bufP], sizeof(macaddr));\
        bufP += 12;                                                 \
        ethtyp = get16msb(bufD, bufP);                              \
        bufP += 2;                                                  \
        tmp = res->label1;                                          \
        goto bridge_rx;                                             \
    default:                                                        \
        goto drop;                                                  \
    }



#define readMpls()                                                  \
    label = get32msb(bufD, bufP);                                   \
    ttl = (label & 0xff) - 1;                                       \
    if (ttl <= 1) goto punt;                                        \
    tmp = label & 0xf00;                                            \
    label = (label >> 12) & 0xfffff;                                \
    hash ^= label;                                                  \
    bufP += 4;                                                      \
    resm = bpf_map_lookup_elem(&labels, &label);                    \
    if (resm == NULL) goto drop;                                    \
    resm->pack++;                                                   \
    resm->byte += bufE - bufD;



#define routeMpls()                                                 \
    vrfk = resm->vrf;                                               \
    switch (resm->ver) {                                            \
    case 4:                                                         \
        ethtyp = ETHERTYPE_IPV4;                                    \
        goto ipv4_rx;                                               \
    case 6:                                                         \
        ethtyp = ETHERTYPE_IPV6;                                    \
        goto ipv6_rx;                                               \
    default:                                                        \
        goto drop;                                                  \
    }



#define switchMpls()                                                \
    case 2:                                                         \
        neik = resm->nexthop;                                       \
        if ((tmp & 0x100) == 0) {                                   \
            bufD[bufP + 3] = ttl;                                   \
            goto ethtyp_tx;                                         \
        }                                                           \
        switch (resm->ver) {                                        \
        case 4:                                                     \
            ethtyp = ETHERTYPE_IPV4;                                \
            goto ethtyp_tx;                                         \
        case 6:                                                     \
            ethtyp = ETHERTYPE_IPV6;                                \
            goto ethtyp_tx;                                         \
        default:                                                    \
            goto drop;                                              \
        }                                                           \
    case 3:                                                         \
        bufP -= 4;                                                  \
        label = (tmp & 0xf00) | ttl | (resm->swap << 12);           \
        put32msb(bufD, bufP, label);                                \
        neik = resm->nexthop;                                       \
        goto ethtyp_tx;                                             \
    case 4:                                                         \
        revalidatePacket(bufP + 14);                                \
        __builtin_memcpy(&macaddr[0], &bufD[bufP], sizeof(macaddr));\
        bufP += 12;                                                 \
        prt = resm->port;                                           \
        goto subif_tx;                                              \
    case 5:                                                         \
        revalidatePacket(bufP + 14);                                \
        __builtin_memcpy(&macaddr[0], &bufD[bufP], sizeof(macaddr));\
        bufP += 12;                                                 \
        ethtyp = get16msb(bufD, bufP);                              \
        bufP += 2;                                                  \
        tmp = resm->port;                                           \
        goto bridge_rx;                                             \
    case 6:                                                         \
        bufP -= 4;                                                  \
        label = (tmp & 0xf00) | ttl | (resm->push << 12);           \
        put32msb(bufD, bufP, label);                                \
        bufP -= 4;                                                  \
        label = (tmp & 0xe00) | ttl | (resm->swap << 12);           \
        put32msb(bufD, bufP, label);                                \
        neik = resm->nexthop;                                       \
        goto ethtyp_tx;                                             \
    case 7:                                                         \
        goto cpu;                                                   \
    case 8:                                                         \
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;         \
        revalidatePacket(14);                                       \
        __builtin_memcpy(&macaddr[0], &bufD[0], 12);                \
        prt = resm->port;                                           \
        continue;                                                   \
    default:                                                        \
        goto drop;


#define extract_layer4(tun)                                         \
    switch (tun.prot) {                                             \
        case IP_PROTOCOL_TCP:                                       \
            revalidatePacket(bufP + 4);                             \
            tun.srcPort = get16msb(bufD, bufP + 0);                 \
            tun.trgPort = get16msb(bufD, bufP + 2);                 \
            break;                                                  \
        case IP_PROTOCOL_UDP:                                       \
            revalidatePacket(bufP + 4);                             \
            tun.srcPort = get16msb(bufD, bufP + 0);                 \
            tun.trgPort = get16msb(bufD, bufP + 2);                 \
            break;                                                  \
        default:                                                    \
            tun.srcPort = 0;                                        \
            tun.trgPort = 0;                                        \
            break;                                                  \
    }



#define ethtyp2ppptyp()                                         \
    switch (ethtyp) {                                           \
    case ETHERTYPE_MPLS_UCAST:                                  \
        ethtyp = PPPTYPE_MPLS_UCAST;                            \
        break;                                                  \
    case ETHERTYPE_IPV4:                                        \
        ethtyp = PPPTYPE_IPV4;                                  \
        break;                                                  \
    case ETHERTYPE_IPV6:                                        \
        ethtyp = PPPTYPE_IPV6;                                  \
        break;                                                  \
    case ETHERTYPE_SGT:                                         \
        ethtyp = PPPTYPE_SGT;                                   \
        break;                                                  \
    case ETHERTYPE_NSH:                                         \
        ethtyp = PPPTYPE_NSH;                                   \
        break;                                                  \
    case ETHERTYPE_ROUTEDMAC:                                   \
        bufP -= 2;                                              \
        put16msb(bufD, bufP, 1);                                \
        ethtyp = PPPTYPE_ROUTEDMAC;                             \
        break;                                                  \
    case ETHERTYPE_POLKA:                                       \
        ethtyp = PPPTYPE_POLKA;                                 \
        break;                                                  \
    default:                                                    \
        goto drop;                                              \
    }


#define ppptyp2ethtyp()                                         \
    if ((ethtyp & 0x8000) != 0) goto cpu;                       \
    switch (ethtyp) {                                           \
    case PPPTYPE_MPLS_UCAST:                                    \
        ethtyp = ETHERTYPE_MPLS_UCAST;                          \
        break;                                                  \
    case PPPTYPE_IPV4:                                          \
        ethtyp = ETHERTYPE_IPV4;                                \
        break;                                                  \
    case PPPTYPE_IPV6:                                          \
        ethtyp = ETHERTYPE_IPV6;                                \
        break;                                                  \
    case PPPTYPE_SGT:                                           \
        ethtyp = ETHERTYPE_SGT;                                 \
        break;                                                  \
    case PPPTYPE_NSH:                                           \
        ethtyp = ETHERTYPE_NSH;                                 \
        break;                                                  \
    case PPPTYPE_ROUTEDMAC:                                     \
        ethtyp = ETHERTYPE_ROUTEDMAC;                           \
        bufP += 2;                                              \
        break;                                                  \
    case PPPTYPE_POLKA:                                         \
        ethtyp = ETHERTYPE_POLKA;                               \
        break;                                                  \
    default:                                                    \
        goto drop;                                              \
    }




#define putSgt()                                                \
    if (vrfp->sgtTag != 0) {                                    \
        bufP -= 2 * sizeof(macaddr);                            \
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;     \
        bufP = 2 * sizeof(macaddr);                             \
        revalidatePacket(3 * sizeof(macaddr));                  \
        bufP -= 8;                                              \
        put16msb(bufD, bufP + 2, 0x0101);                       \
        put16msb(bufD, bufP + 4, 0x0001);                       \
        put16msb(bufD, bufP + 6, sgt);                          \
        ethtyp = ETHERTYPE_SGT;                                 \
        put16msb(bufD, bufP + 0, ethtyp);                       \
    }


#define putIpv4header(proto, src, trg)                          \
    bufP -= 20;                                                 \
    put16msb(bufD, bufP + 0, 0x4500);                           \
    ethtyp = bufE - bufD  - bufP;                               \
    put16msb(bufD, bufP + 2, ethtyp);                           \
    put16msb(bufD, bufP + 4, 0);                                \
    put16msb(bufD, bufP + 6, 0);                                \
    bufD[bufP + 8] = 0xff;                                      \
    bufD[bufP + 9] = proto;                                     \
    ethtyp += 0x4500 + 0xff00 + proto;                          \
    ethtyp += get16msb(src, 0);                                 \
    ethtyp += get16msb(src, 2);                                 \
    ethtyp += get16msb(trg, 0);                                 \
    ethtyp += get16msb(trg, 2);                                 \
    ethtyp = (ethtyp >> 16) + (ethtyp & 0xffff);                \
    ethtyp += (ethtyp >> 16);                                   \
    ethtyp = 0xffff & (~ethtyp);                                \
    put16msb(bufD, bufP + 10, ethtyp);                          \
    __builtin_memcpy(&bufD[bufP + 12], &src, 4);                \
    __builtin_memcpy(&bufD[bufP + 16], &trg, 4);                \
    ethtyp = ETHERTYPE_IPV4;                                    \
    bufP -= 2;                                                  \
    put16msb(bufD, bufP, ethtyp);



#define putIpv6header(proto, src, trg)                          \
    bufP -= 40;                                                 \
    put16msb(bufD, bufP + 0, 0x6000);                           \
    put16msb(bufD, bufP + 2, 0);                                \
    ethtyp = bufE - bufD - bufP - 40;                           \
    put16msb(bufD, bufP + 4, ethtyp);                           \
    bufD[bufP + 6] = proto;                                     \
    bufD[bufP + 7] = 0xff;                                      \
    __builtin_memcpy(&bufD[bufP + 8], &src, 16);                \
    __builtin_memcpy(&bufD[bufP + 24], &trg, 16);               \
    ethtyp = ETHERTYPE_IPV6;                                    \
    bufP -= 2;                                                  \
    put16msb(bufD, bufP, ethtyp);




#define putUdpHeader(ntry)                                      \
    bufP -= 8;                                                  \
    put16msb(bufD, bufP + 0, ntry->srcPort);                    \
    put16msb(bufD, bufP + 2, ntry->trgPort);                    \
    ethtyp = bufE - bufD - bufP;                                \
    put16msb(bufD, bufP + 4, ethtyp);                           \
    put16msb(bufD, bufP + 6, 0);




#define guessEthtyp()                                           \
    switch (bufD[bufP] & 0xf0) {                                \
        case 0x40:                                              \
            ethtyp = ETHERTYPE_IPV4;                            \
            break;                                              \
        case 0x60:                                              \
            ethtyp = ETHERTYPE_IPV6;                            \
            break;                                              \
    default:                                                    \
        goto drop;                                              \
    }





#define crc16calc(tmp, tab, buf, ofs, len)                                      \
    tmp = 0;                                                                    \
    for (__u32 i = 0; i < len; i++) {                                           \
        tmp = ((tmp << 8) & 0xffff) ^ tab[((tmp >> 8) ^ buf[ofs + i]) & 0xff];  \
    }



#define putPppoe()                                              \
    tmp = (bufE - bufD) - bufP;                                 \
    put16msb(bufD, bufP, ethtyp);                               \
    bufP -= sizeof(macaddr);                                    \
    if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;         \
    bufP = sizeof(macaddr);                                     \
    revalidatePacket(sizeof(macaddr));                          \
    bufP -= 6;                                                  \
    put16msb(bufD, bufP + 0, 0x1100);                           \
    put16msb(bufD, bufP + 2, neir->sess);                       \
    put16msb(bufD, bufP + 4, tmp);                              \
    ethtyp = ETHERTYPE_PPPOE_DATA;                              \
    bufP -= 2;                                                  \
    put16msb(bufD, bufP, ethtyp);






// the receive side of proof of transit (0x88b5), the same order of checks as the java reference
// and the c engine; a function of its own, so the verifier checks it once and not once per round
// of the router's loop. returns 0 to drop, 1 to punt, 2 when verified at the egress (the caller
// removes the 32 bytes of headers), or (neighbor << 2) | 3 to send the transit frame on; neighbor
// ids are below 2^30 (neirange)
__attribute__((noinline)) __u32 potReceive(struct xdp_md *ctx, __u32 ofs, __u32 port, __u32 vrf) {
    if (ofs > 256) return 0;
    __u32 prt = port;
    __u32 tmp;
    __s32 ttl;
    struct potport_res *potp = bpf_map_lookup_elem(&potports, &prt);
    if (potp == NULL) return 1;
    __u8* bufE = (__u8*)(__u64)ctx->data_end;
    __u8* bufD = (__u8*)(__u64)ctx->data;
    // one pointer to the polka header, every access a constant offset from it: the verifier
    // proves the bounds once for all of them
    __u8* hdr = bufD + ofs;
    if (hdr + 28 > bufE) {
        __sync_fetch_and_add(&potp->malformed, 1);
        return 0;
    }
    if ((hdr[0] != 0) || (hdr[20] != 0x10)) {
        __sync_fetch_and_add(&potp->malformed, 1);
        return 0;
    }
    __u32 potAlg = hdr[21];
    int potLen = potBodyLen(potAlg);
    if (potLen < 0) {
        __sync_fetch_and_add(&potp->unsupported, 1);
        return 0;
    }
    tmp = get32msb(hdr, 24);
    if ((hdr[22] != potLen) || (tmp == 0) || ((__u64)hdr + 28 + potLen > (__u64)bufE)) {
        __sync_fetch_and_add(&potp->malformed, 1);
        return 0;
    }
    if ((potp->algs & (1ULL << (potAlg & 63))) == 0) {
        __sync_fetch_and_add(&potp->unsupported, 1);
        return 0;
    }
    // a port accepts only implemented algorithms (potport), all with a 4 byte body
    if (!potImplemented(potAlg)) {
        __sync_fetch_and_add(&potp->unsupported, 1);
        return 0;
    }
    if (hdr + 32 > bufE) return 0;
    ttl = hdr[1];
    if ((ttl & 0xff) <= 1) {
        __sync_fetch_and_add(&potp->ttl, 1);
        return 0;
    }
    ttl--;
    hdr[1] = ttl;
    struct polpol_res *potl = bpf_map_lookup_elem(&polpols, &prt);
    if (potl == NULL) return 0;
    potl->pack++;
    potl->byte += bufE - bufD;
    crc16calc(tmp, potl->tab, hdr, 4, 14);
    tmp ^= get16msb(hdr, 18);
    if (tmp == 0) {
        struct potprof_key potk = {};
        potk.vrf = vrf;
        potk.profile = get32msb(hdr, 24);
        struct potprof_res *potf = bpf_map_lookup_elem(&potprofs, &potk);
        if (potf == NULL) {
            __sync_fetch_and_add(&potp->unknown, 1);
            return 0;
        }
        tmp = 1;
        if (potAlg != potf->alg) __sync_fetch_and_add(&potf->algmis, 1);
        else if (hdr[23] != potf->epoch) __sync_fetch_and_add(&potf->stale, 1);
        else if ((get32msb(hdr, 4) != get32msb(potf->rid, 0)) || (get32msb(hdr, 8) != get32msb(potf->rid, 4)) ||
                 (get32msb(hdr, 12) != get32msb(potf->rid, 8)) || (get32msb(hdr, 16) != get32msb(potf->rid, 12))) __sync_fetch_and_add(&potf->route, 1);
        else if (get32msb(hdr, 28) != get32msb(potf->verifier, 0)) __sync_fetch_and_add(&potf->fail, 1);
        else {
            __sync_fetch_and_add(&potf->pass, 1);
            tmp = 0;
        }
        if ((tmp != 0) && (potf->enforce != 0)) return 0;
        return 2;
    }
    __u32 potNew = get32msb(hdr, 28);
    potNew = potHop(potNew, potl->poly, tmp);
    put32msb(hdr, 28, potNew);
    struct polidx_key polk = {};
    polk.vrf = vrf;
    polk.idx = tmp;
    // pot packets are counted by potport, not in the polka index counters
    struct polidx_res *poli = bpf_map_lookup_elem(&polidxs, &polk);
    if (poli == NULL) return 0;
    __u32 nei = poli->nexthop;
    if (nei >= (1U << 30)) return 0;
    __sync_fetch_and_add(&potp->transit, 1);
    return (nei << 2) | 3;
}



SEC("p4xdp_router")
__u32 xdp_router(struct xdp_md *ctx) {

    __u8* bufE;
    __u8* bufD;
    __u8 macaddr[6 + 6];
    revalidatePacket(sizeof(macaddr) + 8);
    __builtin_memcpy(macaddr, &bufD[0], sizeof(macaddr));

    __u32 prt = 0;
    __u32* cpuPort = bpf_map_lookup_elem(&cpu_port, &prt);
    if (cpuPort == NULL) goto drop;

    prt = ctx->ingress_ifindex;
    struct port_res* rxport = bpf_map_lookup_elem(&rx_ports, &prt);
    if (rxport == NULL) goto drop;
    rxport->pack++;
    rxport->byte += bufE - bufD;
    if (prt == *cpuPort) {
        prt = get32msb(bufD, 0);
        struct port_res* txport = bpf_map_lookup_elem(&tx_ports, &prt);
        if (txport == NULL) goto drop;
        txport->pack++;
        txport->byte += bufE - bufD;
        if (bpf_xdp_adjust_head(ctx, 4) != 0) goto drop;
        return bpf_redirect_map(&tx_devs, prt, 0);
    }
    prt = rxport->idx;

#ifdef HAVE_NOHW

    goto cpu;

#else
    __u32 hash = get32msb(macaddr, 0);
    hash ^= get32msb(macaddr, 4);
    hash ^= get32msb(macaddr, 8);
    __u32 sgt = 0;
    __s32 vrfn = 0;

    for (__u32 rounds = 0; rounds < 6; rounds++) {

        __u64 bufP = sizeof(macaddr) + 2;
        revalidatePacket(bufP);
        __u32 ethtyp = get16msb(bufD, bufP - 2);
        __u32 vrfk = 0;
        __u32 neik = 0;
        __s32 ttl = 0;
        __u32 tmp = 0;
        union {
            struct route4_key rou4;
            struct tunnel4_key tun4;
            struct route6_key rou6;
            struct tunnel6_key tun6;
            struct vlan_key vlnk;
            struct pppoe_key pppk;
            struct nsh_key nshk;
            struct polidx_key polk;
            struct potprot_key pott;
            struct bridge_key brdk;
        } u = {};

        struct vrfp_res* vrfp = bpf_map_lookup_elem(&vrf_port, &prt);
        if (vrfp == NULL) goto etyped_rx;
        if (vrfn < 0) {
            vrfk = -vrfn;
            vrfn = 0;
            bufP += 40;
            ethtyp = ETHERTYPE_IPV6;
            goto ipv6_rx;
        }
        if (vrfn > 0) {
            vrfk = vrfn;
            vrfn = 0;
            bufP += 40;
            ethtyp = ETHERTYPE_IPV4;
            goto ipv4_rx;
        }
        vrfk = vrfp->vrf;
        vrfp->packRx++;
        vrfp->byteRx += bufE - bufD;
        if (vrfp->sgtTag != 0) {
            revalidatePacket(bufP + 12);
            if (ethtyp != ETHERTYPE_SGT) goto drop;
            if (get32msb(bufD, bufP + 0) != 0x01010001) goto drop;
            sgt = get16msb(bufD, bufP + 4);
            ethtyp = get16msb(bufD, bufP + 6);
            bufP += 8;
        }
        if (vrfp->sgtSet >= 0) {
            sgt = vrfp->sgtSet;
        }
        switch (vrfp->cmd) {
        case 1: // route
            break;
        case 2: // bridge
            tmp = vrfp->bridge;
            switch (ethtyp) {
            case ETHERTYPE_IPV4: // ipv4
                if (vrfp->pmtud4 > 0) {
                    if ((bufE - bufD - bufP) > vrfp->pmtud4) goto punt;
                }
                break;
            case ETHERTYPE_IPV6: // ipv6
                if (vrfp->pmtud6 > 0) {
                    if ((bufE - bufD - bufP) > vrfp->pmtud6) goto punt;
                }
                break;
            case ETHERTYPE_ROUTEDMAC:
                goto etyped_rx;
                break;
            }
            goto bridge_rx;
        case 3: // xconn
            bufP -= 2;
            bufP -= 12;
            bufP -= 2 * sizeof(macaddr);
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = 2 * sizeof(macaddr);
            revalidatePacket(3 * sizeof(macaddr));
            __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
            ethtyp = ETHERTYPE_MPLS_UCAST;
            bufP -= 4;
            ttl = 0x1ff | (vrfp->label2 << 12);
            put32msb(bufD, bufP, ttl);
            bufP -= 4;
            ttl = 0xff | (vrfp->label1 << 12);
            put32msb(bufD, bufP, ttl);
            neik = vrfp->nexthop;
            goto ethtyp_tx;
        case 4: // loconnifc
            prt = vrfp->label1;
            bufP -= 2;
            put16msb(bufD, bufP, ethtyp);
            goto subif_tx;
        case 5: // loconnnei
            neik = vrfp->label1;
            goto ethtyp_tx;
        case 6: // nshconn
            bufP -= 2;
            put16msb(bufD, bufP, ethtyp);
            bufP -= 12;
            bufP -= 2 * sizeof(macaddr);
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = 2 * sizeof(macaddr);
            revalidatePacket(3 * sizeof(macaddr));
            __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
            bufP -= 8;
            put16msb(bufD, bufP + 0, 0xfc2);
            put16msb(bufD, bufP + 2, 0x203);
            tmp = (vrfp->label1 << 8) | vrfp->label2;
            put32msb(bufD, bufP + 4, tmp);
            goto nsh_rx;
        default:
            break;
        }

etyped_rx:
        switch (ethtyp) {
        case ETHERTYPE_MPLS_UCAST:
            if (vrfp == NULL) goto drop;
            if (vrfp->mpls == 0) goto drop;
            revalidatePacket(bufP + 12);
            __u32 label;
            struct label_res* resm;
            readMpls();
            switch (resm->cmd) {
            case 1:
                if ((tmp & 0x100) == 0) {
                    bufD[bufP + 3] = ttl + 1;
                    readMpls();
                    switch (resm->cmd) {
                    case 1:
                        if ((tmp & 0x100) == 0) goto drop;
                        routeMpls();
                        switchMpls();
                    }
                }
                routeMpls();
                switchMpls();
            }
            goto drop;
        case ETHERTYPE_IPV4:
            if (vrfp == NULL) goto drop;
ipv4_rx:
            revalidatePacket(bufP + 20);
            if ((bufD[bufP + 0] & 0xf0) != 0x40) goto drop;
            if ((bufD[bufP + 0] & 0xf) < 5) goto drop;
            if (vrfp->pmtud4 > 0) {
                if ((bufE - bufD - bufP) > vrfp->pmtud4) goto punt;
            }
            ttl = bufD[bufP + 8] - 1;
            if (ttl <= 1) goto punt;
            if (bufD[bufP + 9] == 46) goto cpu;
            bufD[bufP + 8] = ttl;
            update_chksum(bufP + 10, -1);
            ttl |= vrfp->pttl4;
            u.rou4.bits = (sizeof(u.rou4) * 8) - routes_bits;
            u.rou4.vrf = vrfk;
            if (vrfp->verify4 > 0) {
                __builtin_memcpy(u.rou4.addr, &bufD[bufP + 12], sizeof(u.rou4.addr));
                struct routes_res* res4 = bpf_map_lookup_elem(&routes4, &u.rou4);
                if (res4 == NULL) goto punt;
                if (res4->cmd == 5) goto drop;
                if (vrfp->verify4 > 1) {
                    neik = res4->nexthop;
                    struct neigh_res* neir = bpf_map_lookup_elem(&neighs, &neik);
                    if (neir == NULL) goto punt;
                    if (neir->aclport != prt) goto punt;
                }
            }
            __builtin_memcpy(u.rou4.addr, &bufD[bufP + 16], sizeof(u.rou4.addr));
            struct routes_res* res4 = bpf_map_lookup_elem(&routes4, &u.rou4);
            if (res4 == NULL) goto punt;
            hash ^= get32msb(bufD, bufP + 12);
            hash ^= get32msb(bufD, bufP + 16);
            doRouted(res4, IP_PROTOCOL_IPV4);
            u.tun4.vrf = vrfk;
            u.tun4.prot = bufD[bufP + 9];
            __builtin_memcpy(u.tun4.srcAddr, &bufD[bufP + 12], sizeof(u.tun4.srcAddr));
            __builtin_memcpy(u.tun4.trgAddr, &bufD[bufP + 16], sizeof(u.tun4.trgAddr));
            bufP += 20;
            extract_layer4(u.tun4);
            struct tunnel_res* tunr = bpf_map_lookup_elem(&tunnels4, &u.tun4);
            goto doTunnel;
        case ETHERTYPE_IPV6:
            if (vrfp == NULL) goto drop;
ipv6_rx:
            revalidatePacket(bufP + 40);
            if ((bufD[bufP + 0] & 0xf0) != 0x60) goto drop;
            if (vrfp->pmtud6 > 0) {
                if ((bufE - bufD - bufP) > vrfp->pmtud6) goto punt;
            }
            ttl = bufD[bufP + 7] - 1;
            if (ttl <= 1) goto punt;
            if (bufD[bufP + 6] == 0) goto cpu;
            bufD[bufP + 7] = ttl;
            ttl |= vrfp->pttl6;
            u.rou6.bits = (sizeof(u.rou6) * 8) - routes_bits;
            u.rou6.vrf = vrfk;
            if (vrfp->verify6 > 0) {
                __builtin_memcpy(u.rou6.addr, &bufD[bufP + 8], sizeof(u.rou6.addr));
                struct routes_res* res6 = bpf_map_lookup_elem(&routes6, &u.rou6);
                if (res6 == NULL) goto punt;
                if (res6->cmd == 5) goto drop;
                if (vrfp->verify6 > 1) {
                    neik = res6->nexthop;
                    struct neigh_res* neir = bpf_map_lookup_elem(&neighs, &neik);
                    if (neir == NULL) goto punt;
                    if (neir->aclport != prt) goto punt;
                }
            }
            __builtin_memcpy(u.rou6.addr, &bufD[bufP + 24], sizeof(u.rou6.addr));
            struct routes_res* res6 = bpf_map_lookup_elem(&routes6, &u.rou6);
            if (res6 == NULL) goto punt;
            hash ^= get32msb(bufD, bufP + 8);
            hash ^= get32msb(bufD, bufP + 12);
            hash ^= get32msb(bufD, bufP + 16);
            hash ^= get32msb(bufD, bufP + 20);
            hash ^= get32msb(bufD, bufP + 24);
            hash ^= get32msb(bufD, bufP + 28);
            hash ^= get32msb(bufD, bufP + 32);
            hash ^= get32msb(bufD, bufP + 36);
            doRouted(res6, IP_PROTOCOL_IPV6);
            u.tun6.vrf = vrfk;
            u.tun6.prot = bufD[bufP + 6];
            __builtin_memcpy(u.tun6.srcAddr, &bufD[bufP + 8], sizeof(u.tun6.srcAddr));
            __builtin_memcpy(u.tun6.trgAddr, &bufD[bufP + 24], sizeof(u.tun6.trgAddr));
            bufP += 40;
            extract_layer4(u.tun6);
            tunr = bpf_map_lookup_elem(&tunnels6, &u.tun6);
doTunnel:
            if (tunr == NULL) goto cpu;
            tunr->pack++;
            tunr->byte += bufE - bufD;
            switch (tunr->cmd) {
            case 1: // gre
                bufP += 2;
                break;
            case 2: // l2tp
                bufP += 8;
                revalidatePacket(bufP + 14);
                if ((get16msb(bufD, bufP) & 0x8000) != 0) goto cpu;
                bufP += 8;
                bufP += 2;
                ethtyp = get16msb(bufD, bufP);
                ppptyp2ethtyp();
                put16msb(bufD, bufP, ethtyp);
                break;
            case 3: // l3tp
                bufP += 4;
                revalidatePacket(bufP + 4);
                ethtyp = get16msb(bufD, bufP);
                ppptyp2ethtyp();
                put16msb(bufD, bufP, ethtyp);
                break;
            case 4: // gtp
                bufP += 8;
                bufP += 8;
                revalidatePacket(bufP + 4);
                guessEthtyp();
                bufP -= 2;
                put16msb(bufD, bufP, ethtyp);
                break;
            case 5: // pckoudp
                bufP += 8;
                revalidatePacket(bufP + 4);
                bufP -= 2;
                ethtyp = ETHERTYPE_ROUTEDMAC;
                put16msb(bufD, bufP, ethtyp);
                break;
            case 6: // vxlan
                bufP += 8;
                bufP += 8;
                revalidatePacket(bufP + 4);
                bufP -= 2;
                ethtyp = ETHERTYPE_ROUTEDMAC;
                put16msb(bufD, bufP, ethtyp);
                break;
            case 7: // srv
                revalidatePacket(bufP + 4);
                bufP -= 2;
                ethtyp = ETHERTYPE_ROUTEDMAC;
                put16msb(bufD, bufP, ethtyp);
                break;
            default:
                goto drop;
            }
            prt = tunr->aclport;
            if (bpf_xdp_adjust_head(ctx, bufP - sizeof(macaddr)) != 0) goto drop;
            continue;
        case ETHERTYPE_VLAN:
            revalidatePacket(bufP + 4);
            u.vlnk.port = prt;
            u.vlnk.vlan = get16msb(bufD, bufP) & 0xfff;
            bufP += 4;
            __u32* res = bpf_map_lookup_elem(&vlan_in, &u.vlnk);
            if (res == NULL) goto drop;
            prt = *res;
            if (bpf_xdp_adjust_head(ctx, bufP - sizeof(macaddr) - 2) != 0) goto drop;
            continue;
        case ETHERTYPE_PPPOE_DATA:
            revalidatePacket(bufP + 12);
            u.pppk.port = prt;
            u.pppk.sess = get16msb(bufD, bufP + 2);
            res = bpf_map_lookup_elem(&pppoes, &u.pppk);
            if (res == NULL) goto drop;
            ethtyp = get16msb(bufD, bufP + 6);
            bufP += 8;
            ppptyp2ethtyp();
            put16msb(bufD, bufP - 2, ethtyp);
            prt = *res;
            if (bpf_xdp_adjust_head(ctx, bufP - sizeof(macaddr) - 2) != 0) goto drop;
            continue;
        case ETHERTYPE_NSH:
            if (vrfp == NULL) goto drop;
            if (vrfp->nsh == 0) goto drop;
nsh_rx:
            revalidatePacket(bufP + 8);
            ttl = get16msb(bufD, bufP + 0);
            if ((ttl & 0xe000) != 0) goto drop;
            if (((ttl >> 6) & 0x3f) <= 1) goto punt;
            tmp = get32msb(bufD, bufP + 4);
            ethtyp = bufD[bufP + 3];
            u.nshk.sp = tmp >> 8;
            u.nshk.si = tmp & 0xff;
            hash ^= tmp;
            struct nsh_res *nshr = bpf_map_lookup_elem(&nshs, &u.nshk);
            if (nshr == NULL) goto drop;
            nshr->pack++;
            nshr->byte += bufE - bufD;
            switch (nshr->cmd) {
            case 1:
                ttl = ttl - 0x40;
                put16msb(bufD, bufP + 0, ttl);
                put32msb(bufD, bufP + 4, nshr->trg);
                ethtyp = ETHERTYPE_NSH;
                bufP -= 2;
                put16msb(bufD, bufP, ethtyp);
                __builtin_memcpy(&macaddr[0], &nshr->macs, 12);
                prt = nshr->port;
                goto subif_tx;
            case 2:
                bufP += 8;
                switch (ethtyp) {
                case 5:
                    ethtyp = ETHERTYPE_MPLS_UCAST;
                    break;
                case 1:
                    ethtyp = ETHERTYPE_IPV4;
                    break;
                case 2:
                    ethtyp = ETHERTYPE_IPV6;
                    break;
                case 3:
                    if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                    continue;
                }
                revalidatePacket(bufP + 2);
                bufP -= 2;
                put16msb(bufD, bufP, ethtyp);
                bufP -= sizeof(macaddr);
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                continue;
            case 3:
                ttl = ttl - 0x40;
                put16msb(bufD, bufP + 0, ttl);
                put32msb(bufD, bufP + 4, nshr->trg);
                ethtyp = ETHERTYPE_NSH;
                neik = nshr->port;
                goto ethtyp_tx;
            }
            goto drop;
        case ETHERTYPE_POLKA:
            if (vrfp == NULL) goto drop;
            revalidatePacket(bufP + 20);
            struct polpol_res *polr = bpf_map_lookup_elem(&polpols, &prt);
            if (polr == NULL) goto drop;
            polr->pack++;
            polr->byte += bufE - bufD;
            ttl = bufD[bufP + 1];
            if ((ttl & 0xff) <= 1) goto punt;
            ttl--;
            bufD[bufP + 1] = ttl;
            crc16calc(tmp, polr->tab, bufD, bufP + 4, 14);
            tmp ^= get16msb(bufD, bufP + 18);
            // polka: zero is ours, mpolka: only the lowest bit is ours
            if (tmp == (bufD[bufP + 0] != 0)) {
                // plain polka (version 0, never mpolka, ADR-0006 section 8) ending here on a route
                // a pot profile protects: the header was stripped
                if (bufD[bufP + 0] == 0) {
                    u.pott.vrf = vrfk;
                    __builtin_memcpy(u.pott.rid, &bufD[bufP + 4], 16);
                    struct potprot_res *potr = bpf_map_lookup_elem(&potprots, &u.pott);
                    if (potr != NULL) {
                        __sync_fetch_and_add(&potr->missing, 1);
                        if (potr->enforce > 0) goto drop;
                    }
                }
                ethtyp = get16msb(bufD, bufP + 2);
                bufP += 20;
                bufP -= 2;
                put16msb(bufD, bufP, ethtyp);
                bufP -= sizeof(macaddr);
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                continue;
            }
            if (bufD[bufP + 0] != 0) goto mpolka_tx;
            u.polk.vrf = vrfk;
            u.polk.idx = tmp;
            struct polidx_res *poli = bpf_map_lookup_elem(&polidxs, &u.polk);
            if (poli == NULL) goto drop;
            poli->pack++;
            poli->byte += bufE - bufD;
            ethtyp = ETHERTYPE_POLKA;
            neik = poli->nexthop;
            goto ethtyp_tx;
mpolka_tx:
            {}
            struct mpolka_tag tag;
            neik = 0;
            struct mpolka_tab* mtab = bpf_map_lookup_elem(&mpolka_tabs, &neik);
            if (mtab == NULL) goto drop;
            neik = maxPorts;
            struct mpolka_seq* mseq = bpf_map_lookup_elem(&mpolka_seqs, &neik);
            if (mseq == NULL) goto drop;
            mseq->seq++;
            tag.magic1 = mtab->magic1;
            tag.magic2 = mtab->magic2;
            tag.vrf = vrfk;
            tag.port = prt;
            tag.bits = tmp;
            tag.seq = mseq->seq;
            bufP -= 2;
            put16msb(bufD, bufP, ETHERTYPE_POLKA);
            bufP -= sizeof(macaddr) + sizeof(tag);
            if (bpf_xdp_adjust_head(ctx, (__s32)bufP) != 0) goto drop;
            revalidatePacket(sizeof(tag) + sizeof(macaddr));
            __builtin_memcpy(&bufD[0], &tag, sizeof(tag));
            __builtin_memcpy(&bufD[sizeof(tag)], &macaddr[0], sizeof(macaddr));
            return bpf_redirect_map(&mpolka_devs, 0, BPF_F_BROADCAST);
        case ETHERTYPE_POLKA_POT:
            if (vrfp == NULL) goto drop;
            tmp = potReceive(ctx, bufP, prt, vrfk);
            switch (tmp & 3) {
            case 0:
                goto drop;
            case 1:
                goto punt;
            case 2:
                // verified at the egress: on with the inner packet, as plain polka does
                revalidatePacket(bufP + 32);
                ethtyp = get16msb(bufD, bufP + 2);
                bufP += 32;
                bufP -= 2;
                put16msb(bufD, bufP, ethtyp);
                bufP -= sizeof(macaddr);
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                continue;
            default:
                revalidatePacket(bufP + 32);
                neik = tmp >> 2;
                ethtyp = ETHERTYPE_POLKA_POT;
                goto ethtyp_tx;
            }
        case ETHERTYPE_ROUTEDMAC:
            if (vrfp == NULL) goto drop;
            if (vrfp->cmd != 2) goto drop;
            revalidatePacket(bufP + 20);
            __builtin_memcpy(&macaddr[0], &bufD[bufP], 12);
            bufP += 12;
            ethtyp = get16msb(bufD, bufP);
            bufP += 2;
            tmp = vrfp->bridge;
bridge_rx:
            __builtin_memcpy(u.brdk.mac, &macaddr[6], 6);
            u.brdk.id = tmp;
            u.brdk.mac[6] = 0;
            u.brdk.mac[7] = 0;
            struct bridge_res* brdr = bpf_map_lookup_elem(&bridges, &u.brdk);
            if (brdr == NULL) goto cpu;
            brdr->packRx++;
            brdr->byteRx += bufE - bufD;
            __builtin_memcpy(u.brdk.mac, &macaddr[0], 6);
            brdr = bpf_map_lookup_elem(&bridges, &u.brdk);
            if (brdr == NULL) goto cpu;
            brdr->packTx++;
            brdr->byteTx += bufE - bufD;
            bufP -= 2;
            put16msb(bufD, bufP, ethtyp);
            switch (brdr->cmd) {
            case 1: // port
                prt = brdr->port;
                goto subif_tx;
            case 2: // vpls
                bufP -= 12;
                bufP -= 2 * sizeof(macaddr);
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                bufP = 2 * sizeof(macaddr);
                revalidatePacket(3 * sizeof(macaddr));
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                ethtyp = ETHERTYPE_MPLS_UCAST;
                bufP -= 4;
                tmp = 0x1ff | (brdr->label2 << 12);
                put32msb(bufD, bufP, tmp);
                bufP -= 4;
                tmp = 0xff | (brdr->label1 << 12);
                put32msb(bufD, bufP, tmp);
                neik = brdr->nexthop;
                goto ethtyp_tx;
            case 3: // routed
                bufP -= 12;
                bufP -= 2 * sizeof(macaddr);
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                bufP = 2 * sizeof(macaddr);
                revalidatePacket(3 * sizeof(macaddr));
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                ethtyp = ETHERTYPE_ROUTEDMAC;
                neik = brdr->nexthop;
                goto ethtyp_tx;
            case 4: // pckoudp
                bufP -= 2 * sizeof(macaddr);
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                bufP = 2 * sizeof(macaddr);
                revalidatePacket(3 * sizeof(macaddr));
                bufP -= 12;
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                goto bridgelayer4;
            case 5: // vxlan
                bufP -= 3 * sizeof(macaddr);
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                bufP = 3 * sizeof(macaddr);
                revalidatePacket(3 * sizeof(macaddr));
                bufP -= 12;
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                bufP -= 8;
                put16msb(bufD, bufP + 0, 0x800);
                put16msb(bufD, bufP + 2, 0);
                tmp = brdr->label1 << 8;
                put32msb(bufD, bufP + 4, tmp);
                goto bridgelayer4;
            case 6: // srv
                bufP -= 12;
                __builtin_memcpy(&bufD[bufP], &macaddr[0], sizeof(macaddr));
                tmp = IP_PROTOCOL_SRL2;
                goto bridgelayer3;
            }
            goto drop;
bridgelayer4:
            putUdpHeader(brdr);
            tmp = IP_PROTOCOL_UDP;
bridgelayer3:
            bufP -= sizeof(macaddr) + 60;
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = sizeof(macaddr) + 60;
            revalidatePacket(bufP);
            neik = brdr->nexthop;
            if (brdr->cmd2 == 1) {
                putIpv4header(tmp, brdr->srcAddr, brdr->trgAddr);
                goto nethtyp_tx;
            } else {
                putIpv6header(tmp, brdr->srcAddr, brdr->trgAddr);
                goto nethtyp_tx;
            }

        case ETHERTYPE_PPPOE_CTRL:
            goto cpu;
        case ETHERTYPE_ARP:
            goto cpu;
        case ETHERTYPE_LACP:
            goto cpu;
        case ETHERTYPE_LLDP:
            goto cpu;
        default:
            if (ethtyp < 1500) goto cpu;
            goto punt;
        }

ethtyp_tx:
        bufP -= 2;
        put16msb(bufD, bufP, ethtyp);
nethtyp_tx:
        {}
        struct neigh_res* neir = bpf_map_lookup_elem(&neighs, &neik);
        if (neir == NULL) goto punt;
        neir->pack++;
        neir->byte += bufE - bufD;
        __builtin_memcpy(&macaddr[0], neir->macs, sizeof(neir->macs));
        prt = neir->aclport;
        vrfp = bpf_map_lookup_elem(&vrf_port, &prt);
        if ((neir->cmd > 1) && (vrfp != NULL)) {
            vrfp->packTx++;
            vrfp->byteTx += bufE - bufD;
            putSgt();
        }
        prt = neir->port;
        switch (neir->cmd) {
        case 1: // raw
            goto subif_tx;
        case 2: // pppoe
            ethtyp2ppptyp();
            putPppoe();
            goto subif_tx;
        case 3: // gre
            bufP -= 2;
            put16msb(bufD, bufP, 0x0000);
            tmp = IP_PROTOCOL_GRE;
            goto neighlayer3;
        case 4: // l2tp
            ethtyp2ppptyp();
            put16msb(bufD, bufP, ethtyp);
            bufP -= 2 * sizeof(macaddr);
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = 2 * sizeof(macaddr);
            revalidatePacket(3 * sizeof(macaddr));
            bufP -= 10;
            put16msb(bufD, bufP + 0, 0x0202);
            put32msb(bufD, bufP + 2, neir->sess);
            put16msb(bufD, bufP + 6, 0);
            put16msb(bufD, bufP + 8, 0xff03);
            goto neighlayer4;
        case 5: // l3tp
            ethtyp2ppptyp();
            put16msb(bufD, bufP, ethtyp);
            bufP -= 4;
            put32msb(bufD, bufP + 0, neir->sess);
            tmp = IP_PROTOCOL_L2TP;
            goto neighlayer3;
        case 6: // gtp
            bufP -= 2 * sizeof(macaddr);
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = 2 * sizeof(macaddr);
            revalidatePacket(3 * sizeof(macaddr));
            bufP -= 6;
            put16msb(bufD, bufP + 0, 0x30ff);
            ethtyp = bufE - bufD - bufP - 8;
            put16msb(bufD, bufP + 2, ethtyp);
            put32msb(bufD, bufP + 4, neir->sess);
            goto neighlayer4;
        case 7: // pwhe
pwhe:
            bufP -= sizeof(macaddr) + 16;
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = sizeof(macaddr) + 16;
            revalidatePacket(bufP + 2);
            bufP -= sizeof(macaddr);
            __builtin_memcpy(&bufD[bufP], &macaddr, sizeof(macaddr));
            bufP -= 4;
            tmp = 0x1ff | (neir->trgPort << 12);
            put32msb(bufD, bufP, tmp);
            bufP -= 4;
            tmp = 0xff | (neir->srcPort << 12);
            put32msb(bufD, bufP, tmp);
            ethtyp = ETHERTYPE_MPLS_UCAST;
            bufP -= 2;
            put16msb(bufD, bufP, ethtyp);
            __builtin_memcpy(&macaddr[0], neir->mac2, sizeof(neir->mac2));
            goto subif_tx;
        case 8: // labels
            bufP -= sizeof(macaddr) + 44;
            if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
            bufP = sizeof(macaddr) + 44;
            revalidatePacket(bufP + 2);
            bufP += 2;
            if (neir->sess >= 1) {
                bufP -= 4;
                tmp = 0xff | (neir->trgPort << 12);
                if (ethtyp != ETHERTYPE_MPLS_UCAST) tmp |= 0x100;
                put32msb(bufD, bufP, tmp);
                ethtyp = ETHERTYPE_MPLS_UCAST;
            }
            if (neir->sess >= 2) {
                bufP -= 4;
                tmp = 0xff | (neir->srcPort << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 3) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->srcAddr[0]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 4) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->srcAddr[4]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 5) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->srcAddr[8]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 6) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->srcAddr[12]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 7) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->trgAddr[0]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 8) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->trgAddr[4]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 9) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->trgAddr[8]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            if (neir->sess >= 10) {
                bufP -= 4;
                tmp = 0xff | (*((int*)&neir->trgAddr[12]) << 12);
                put32msb(bufD, bufP, tmp);
            }
            bufP -= 2;
            put16msb(bufD, bufP, ethtyp);
            goto subif_tx;
        case 9: // pppwhe
            ethtyp2ppptyp();
            putPppoe();
            goto pwhe;
        }
        goto drop;

neighlayer4:
        putUdpHeader(neir);
        tmp = IP_PROTOCOL_UDP;
neighlayer3:
        bufP -= sizeof(macaddr) + 60;
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
        bufP = sizeof(macaddr) + 60;
        revalidatePacket(bufP);
        if (neir->cmd2 == 1) {
            putIpv4header(tmp, neir->srcAddr, neir->trgAddr);
        } else {
            putIpv6header(tmp, neir->srcAddr, neir->trgAddr);
        }

subif_tx:
        vrfp = bpf_map_lookup_elem(&vrf_port, &prt);
        if (vrfp != NULL) {
            vrfp->packTx++;
            vrfp->byteTx += bufE - bufD;
            putSgt();
        }
        struct vlan_res* vlnr = bpf_map_lookup_elem(&vlan_out, &prt);
        if (vlnr != NULL) {
            hash ^= vlnr->vlan;
            bufP -= 2;
            put16msb(bufD, bufP, vlnr->vlan);
            bufP -= 2;
            put16msb(bufD, bufP, ETHERTYPE_VLAN);
            if (vlnr->vlan2 > 0) {
                prt = vlnr->port2;
                vrfp = bpf_map_lookup_elem(&vrf_port, &prt);
                if (vrfp != NULL) {
                    vrfp->packTx++;
                    vrfp->byteTx += bufE - bufD;
                    putSgt();
                }
                bufP -= sizeof(macaddr);
                if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
                bufP = sizeof(macaddr);
                revalidatePacket(bufP + 2);
                hash ^= vlnr->vlan2;
                bufP -= 2;
                put16msb(bufD, bufP, vlnr->vlan2);
                bufP -= 2;
                put16msb(bufD, bufP, ETHERTYPE_VLAN);
            }
            prt = vlnr->port;
            vlnr->pack++;
            vlnr->byte += bufE - bufD;
            vrfp = bpf_map_lookup_elem(&vrf_port, &prt);
            if (vrfp != NULL) {
                vrfp->packTx++;
                vrfp->byteTx += bufE - bufD;
                putSgt();
            }
        }
        bufP -= sizeof(macaddr);
        if (bpf_xdp_adjust_head(ctx, bufP) != 0) goto drop;
        revalidatePacket(sizeof(macaddr));
        __builtin_memcpy(bufD, &macaddr, sizeof(macaddr));
        struct bundle_res* bunr = bpf_map_lookup_elem(&bundles, &prt);
        if (bunr == NULL) goto done;
        bunr->pack++;
        bunr->byte += bufE - bufD;
        hash = ((hash >> 16) ^ hash) & 0xffff;
        hash = ((hash >> 8) ^ hash) & 0xff;
        hash = ((hash >> 4) ^ hash) & 0xf;
        prt = bunr->out[hash];
        if (bunr->cmd != 2) goto done;

    }

    goto drop;

done:
    {}
    struct port_res* txport = bpf_map_lookup_elem(&tx_ports, &prt);
    if (txport == NULL) goto drop;
    txport->pack++;
    txport->byte += bufE - bufD;
    return bpf_redirect_map(&tx_devs, prt, 0);

punt:
    {}
    __u32 tmp = 1;
    __u32* remain = bpf_map_lookup_elem(&cpu_port, &tmp);
    if (remain == NULL) goto drop;
    if (*remain < 1) goto drop;
    (*remain)--;

#endif

cpu:
    if (bpf_xdp_adjust_head(ctx, -4) != 0) goto drop;
    revalidatePacket(sizeof(macaddr) + 4);
    put32msb(bufD, 0, prt);
    __builtin_memcpy(&bufD[4], &macaddr, sizeof(macaddr));
    return bpf_redirect_map(&tx_devs, maxPorts, 0);
drop:
    return XDP_DROP;
}


// runs once per mpolka copy, right before it leaves on the device
SEC("xdp/devmap")
__u32 mpolka_egress(struct xdp_md *ctx) {

    __u8* bufE = (__u8*)(__u64)ctx->data_end;
    __u8* bufD = (__u8*)(__u64)ctx->data;
    struct mpolka_tag tag;
    __u8 macaddr[6 + 6];
    if ((bufD + sizeof(tag) + sizeof(macaddr) + 2 + 20) > bufE) return XDP_PASS;
    __builtin_memcpy(&tag, bufD, sizeof(tag));

    __u32 i = 0;
    struct mpolka_tab* mtab = bpf_map_lookup_elem(&mpolka_tabs, &i);
    if (mtab == NULL) return XDP_DROP;
    if (tag.magic1 != mtab->magic1) return XDP_PASS;
    if (tag.magic2 != mtab->magic2) return XDP_PASS;

    __u32* cpuPort = bpf_map_lookup_elem(&cpu_port, &i);
    if (cpuPort == NULL) goto drop;
    __u32 dev = ctx->egress_ifindex;
    if (dev == *cpuPort) {
        // replicated and also ours: the controller gets it decapsulated
        if ((tag.bits & 1) == 0) goto drop;
        bufD += sizeof(tag);
        __builtin_memcpy(macaddr, bufD, sizeof(macaddr));
        i = get16msb(bufD, sizeof(macaddr) + 2 + 2);
        if (bpf_xdp_adjust_head(ctx, sizeof(tag) + 20 - 4) != 0) goto drop;
        revalidatePacket(4 + sizeof(macaddr) + 2);
        put32msb(bufD, 0, tag.port);
        __builtin_memcpy(&bufD[4], macaddr, sizeof(macaddr));
        put16msb(bufD, 4 + sizeof(macaddr), i);
        return XDP_PASS;
    }

    struct port_res* port = bpf_map_lookup_elem(&rx_ports, &dev);
    if (port == NULL) goto drop;
    i = port->idx;
    struct mpolka_seq* mseq = bpf_map_lookup_elem(&mpolka_seqs, &i);
    if (mseq == NULL) goto drop;
    // neighbors on the same device: the nth copy is for the nth of them
    if (mseq->seq != tag.seq) {
        mseq->seq = tag.seq;
        mseq->num = 0;
    }
    __u32 skip = mseq->num;
    mseq->num++;

    struct mpolka_slot* slot = NULL;
    for (i = 0; i < maxMpolka; i++) {
        struct mpolka_slot* cur = &mtab->slot[i];
        if (cur->dev != dev) continue;
        if (cur->vrf != tag.vrf) continue;
        if ((cur->mask & tag.bits) == 0) continue;
        if (skip == 0) {
            slot = cur;
            break;
        }
        skip--;
    }
    if (slot == NULL) goto drop;

    i = slot->nexthop;
    struct neigh_res* neir = bpf_map_lookup_elem(&neighs, &i);
    if (neir == NULL) goto drop;
    struct polidx_key polk;
    polk.vrf = tag.vrf;
    polk.idx = slot->idx;
    struct polidx_res* poli = bpf_map_lookup_elem(&mpolidxs, &polk);
    if (poli == NULL) goto drop;
    __u64 size = bufE - bufD - sizeof(tag);
    poli->pack++;
    poli->byte += size;
    neir->pack++;
    neir->byte += size;
    __builtin_memcpy(macaddr, neir->macs, sizeof(macaddr));
    i = neir->port;
    struct vrfp_res* vrfp = bpf_map_lookup_elem(&vrf_port, &i);
    if (vrfp != NULL) {
        vrfp->packTx++;
        vrfp->byteTx += size;
    }
    struct vlan_res* vlnr = bpf_map_lookup_elem(&vlan_out, &i);
    __u32 vlan1 = 0;
    __u32 vlan2 = 0;
    if (vlnr != NULL) {
        vlnr->pack++;
        vlnr->byte += size;
        vlan1 = vlnr->vlan;
        vlan2 = vlnr->vlan2;
    }
    if (vlan2 > 0) {
        if (bpf_xdp_adjust_head(ctx, sizeof(tag) - 8) != 0) goto drop;
        revalidatePacket(sizeof(macaddr) + 8);
        put16msb(bufD, sizeof(macaddr) + 0, ETHERTYPE_VLAN);
        put16msb(bufD, sizeof(macaddr) + 2, vlan2);
        put16msb(bufD, sizeof(macaddr) + 4, ETHERTYPE_VLAN);
        put16msb(bufD, sizeof(macaddr) + 6, vlan1);
    } else if (vlnr != NULL) {
        if (bpf_xdp_adjust_head(ctx, sizeof(tag) - 4) != 0) goto drop;
        revalidatePacket(sizeof(macaddr) + 4);
        put16msb(bufD, sizeof(macaddr) + 0, ETHERTYPE_VLAN);
        put16msb(bufD, sizeof(macaddr) + 2, vlan1);
    } else {
        if (bpf_xdp_adjust_head(ctx, sizeof(tag)) != 0) goto drop;
        revalidatePacket(sizeof(macaddr));
    }
    __builtin_memcpy(bufD, macaddr, sizeof(macaddr));
    i = port->idx;
    port = bpf_map_lookup_elem(&tx_ports, &i);
    if (port == NULL) goto drop;
    port->pack++;
    port->byte += bufE - bufD;
    return XDP_PASS;
drop:
    return XDP_DROP;
}

