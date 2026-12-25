// proof of transit conformance for the ebpf dataplane: loads p4xdp_kern.bin, configures it
// through p4xdp_msg.h with the messages the controller sends, and runs every golden vector
// through the verified program with BPF_PROG_TEST_RUN (the same checks as p4potvec.c does
// for the c engine); needs root, as loading the program does
//
// usage: p4xdpvec.bin <vector file> <p4xdp_kern.bin> [<p4xdp_krno.bin>]

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "types.h"
#include "p4xdp_tab.h"

void err(char*buf) {
    printf("%s\n", buf);
    _exit(1);
}

void warn(char*buf) {
    printf("warning: %s\n", buf);
}

int commandSock;
int ifaceId[maxPorts];
char *ifaceName[maxPorts];
int dataPorts;
int cpu_port_fd;
int rx_ports_fd;
int tx_ports_fd;
int vrf_port_fd;
int neighs_fd;
int route4_fd;
int route6_fd;
int tunnel4_fd;
int tunnel6_fd;
int labels_fd;
int bundles_fd;
int vlan_in_fd;
int vlan_out_fd;
int pppoes_fd;
int polpol_fd;
int polidx_fd;
int nsh_fd;
int bridges_fd;
int cpuPort;
// mpolka (p4xdp_msg.h): unused by the vectors, the maps are looked up as in p4xdp_user.c
int txdevs_fd = -1;
int mpolidx_fd = -1;
int mpolkaTab_fd = -1;
int mpolkaDev_fd = -1;
int mpolkaPrg_fd = -1;
struct mpolka_tab mpolkaTab;

#include "p4xdp_msg.h"

#define maxFrame 2048
#define rxIfc 1 // the loopback: test runs need a real ingress device
#define cpuIfc 999

int progFd;
int polys[64];
char ansBuf[65536];

int mapFd(struct bpf_object *obj, char *name, int need) {
    int fd = bpf_object__find_map_fd_by_name(obj, name);
    if ((fd < 0) && need) {
        printf("no map %s\n", name);
        err("error finding table");
    }
    return fd;
}

struct bpf_object *loadProg(char *file) {
    struct bpf_object *obj = bpf_object__open_file(file, NULL);
    if (obj == NULL) return NULL;
    struct bpf_program *prog = bpf_object__next_program(obj, NULL);
    bpf_program__set_type(prog, BPF_PROG_TYPE_XDP);
    if (bpf_object__load(obj)) return NULL;
    progFd = bpf_program__fd(prog);
    cpu_port_fd = mapFd(obj, "cpu_port", 1);
    rx_ports_fd = mapFd(obj, "rx_ports", 1);
    tx_ports_fd = mapFd(obj, "tx_ports", 1);
    vrf_port_fd = mapFd(obj, "vrf_port", 1);
    neighs_fd = mapFd(obj, "neighs", 1);
    route4_fd = mapFd(obj, "routes4", 1);
    route6_fd = mapFd(obj, "routes6", 1);
    tunnel4_fd = mapFd(obj, "tunnels4", 1);
    tunnel6_fd = mapFd(obj, "tunnels6", 1);
    labels_fd = mapFd(obj, "labels", 1);
    bundles_fd = mapFd(obj, "bundles", 1);
    vlan_in_fd = mapFd(obj, "vlan_in", 1);
    vlan_out_fd = mapFd(obj, "vlan_out", 1);
    pppoes_fd = mapFd(obj, "pppoes", 1);
    bridges_fd = mapFd(obj, "bridges", 1);
    polpol_fd = mapFd(obj, "polpols", 1);
    polidx_fd = mapFd(obj, "polidxs", 1);
    nsh_fd = mapFd(obj, "nshs", 1);
    potport_fd = mapFd(obj, "potports", 0);
    potprof_fd = mapFd(obj, "potprofs", 0);
    potprot_fd = mapFd(obj, "potprots", 0);
    // since the mpolka merge the program sends through this devmap (absent in p4xdp_krno)
    txdevs_fd = mapFd(obj, "tx_devs", 0);
    potEnabled = (potport_fd >= 0) && (potprof_fd >= 0) && (potprot_fd >= 0);
    return obj;
}

void clearMap(int fd) {
    if (fd < 0) return;
    unsigned char key[256];
    for (int i = 0; i < 100000; i++) {
        if (bpf_map_get_next_key(fd, NULL, key) != 0) return;
        if (bpf_map_delete_elem(fd, key) != 0) return;
    }
}

// a fresh dataplane: port 0 receives on the loopback, port 1 sends, port 2 is the cpu port
void resetTables() {
    int fds[] = {vrf_port_fd, neighs_fd, route4_fd, route6_fd, tunnel4_fd, tunnel6_fd, labels_fd, bundles_fd,
                 vlan_in_fd, vlan_out_fd, pppoes_fd, bridges_fd, polpol_fd, polidx_fd, nsh_fd, potport_fd, potprof_fd, potprot_fd
                };
    for (unsigned int i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) clearMap(fds[i]);
    potOwnNum = 0;
    __u32 k = 0;
    __u32 v = cpuIfc;
    bpf_map_update_elem(cpu_port_fd, &k, &v, BPF_ANY);
    k = 1;
    v = 1000; // punt credit
    bpf_map_update_elem(cpu_port_fd, &k, &v, BPF_ANY);
    struct port_res prt;
    memset(&prt, 0, sizeof(prt));
    k = rxIfc;
    prt.idx = 0;
    bpf_map_update_elem(rx_ports_fd, &k, &prt, BPF_ANY);
    for (k = 0; k < 3; k++) {
        prt.idx = rxIfc;
        bpf_map_update_elem(tx_ports_fd, &k, &prt, BPF_ANY);
        if (txdevs_fd >= 0) setTxDev(txdevs_fd, k, rxIfc, -1);
    }
    if (txdevs_fd >= 0) setTxDev(txdevs_fd, maxPorts, rxIfc, -1); // the cpu port
}

void docmd(const char *line) {
    unsigned char buf[1024];
    strncpy((char*)buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    doOneCommand(buf);
}

char *field(char *line, char *key, char *res, int max) {
    char pat[64];
    snprintf(pat, sizeof(pat), " %s=", key);
    char *p = strstr(line, pat);
    res[0] = 0;
    if (p == NULL) return res;
    p += strlen(pat);
    int i = 0;
    while ((p[i] != 0) && (p[i] != ' ') && (p[i] != '\n') && (p[i] != '\r') && (i < max - 1)) {
        res[i] = p[i];
        i++;
    }
    res[i] = 0;
    return res;
}

int unhex(char *s, unsigned char *buf, int max) {
    int n = 0;
    for (int i = 0; (s[i] != 0) && (s[i + 1] != 0) && (n < max); i += 2) {
        unsigned int v;
        sscanf(&s[i], "%2x", &v);
        buf[n++] = v;
    }
    return n;
}

__u64 txCount() {
    __u32 k = 1;
    struct port_res prt;
    if (bpf_map_lookup_elem(tx_ports_fd, &k, &prt) != 0) return 0;
    return prt.pack;
}

// run one frame; returns the verdict: 0 drop, 1 forward on port 1, 2 to the cpu port
int runFrame(unsigned char *frame, int len, unsigned char *out, int *outLen) {
    __u64 before = txCount();
    struct xdp_md ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.data_end = len;
    ctx.ingress_ifindex = rxIfc;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame,
                .data_size_in = len,
                .data_out = out,
                .data_size_out = maxFrame,
                .ctx_in = &ctx,
                .ctx_size_in = sizeof(ctx),
                .repeat = 1,
               );
    if (bpf_prog_test_run_opts(progFd, &opts) != 0) {
        *outLen = 0;
        return -1;
    }
    *outLen = opts.data_size_out;
    if (opts.retval != XDP_REDIRECT) return 0;
    if (txCount() > before) return 1;
    return 2;
}

// fail closed: a rejected potroute punts its prefix instead of leaving it to a covering route
int fallbackChecks() {
    int failed = 0;
    unsigned char frame[maxFrame];
    unsigned char out[maxFrame];
    int outLen;
    unsigned char ip[] = {0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x05, 0x00, 0x01, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00};
    memset(frame, 0, 12);
    frame[5] = 1;
    frame[11] = 2;
    memcpy(&frame[12], ip, sizeof(ip));
    resetTables();
    commandTx = fmemopen(ansBuf, sizeof(ansBuf), "w");
    docmd("portvrf_add 0 1");
    docmd("portvrf_add 1 1");
    docmd("neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
    docmd("route4_add 0.0.0.0/0 100 1.1.1.2 1 0");
    int v = runFrame(frame, 12 + sizeof(ip), out, &outLen);
    printf("%s fallback: covering route forwards (%i)\n", v == 1 ? "ok  " : "FAIL", v);
    if (v != 1) failed++;
    docmd("potroute4_add 7 2.2.2.0/24 100 1.1.1.2 1 00000000000000000000000000000000 101 33 0 static 00000000");
    fflush(commandTx);
    int rej = strstr(ansBuf, "fail unsupported-alg") != NULL;
    v = runFrame(frame, 12 + sizeof(ip), out, &outLen);
    printf("%s fallback: rejected potroute4 punts its prefix (answer %s, verdict %i)\n", (rej && v == 2) ? "ok  " : "FAIL", rej ? "fail" : "?", v);
    if (!(rej && v == 2)) failed++;
    docmd("potroute4_del 8 2.2.2.0/24 100 1.1.1.2 1 00000000000000000000000000000000 101 33 0 static 00000000");
    v = runFrame(frame, 12 + sizeof(ip), out, &outLen);
    printf("%s fallback: a rejected deletion removes the punt (%i)\n", v == 1 ? "ok  " : "FAIL", v);
    if (v != 1) failed++;
    fclose(commandTx);
    commandTx = stdout;
    return failed;
}

// ownership of a key (ADR-0009 regression test 5): a delete of another kind is refused, the
// entry stays and ownership-refused grows; the delete of the matching kind removes it
int ownershipCheck(char *name, unsigned char *frame, int len, int want, int wantPot) {
    unsigned char out[maxFrame];
    int outLen;
    int v = runFrame(frame, len, out, &outLen);
    int pot = (v == 1) && (outLen > 14) && (out[12] == 0x88) && (out[13] == 0xb5);
    int ok = (v == want) && (pot == wantPot);
    printf("%s ownership: %s (verdict %i%s)\n", ok ? "ok  " : "FAIL", name, v, pot ? ", pot" : "");
    return ok ? 0 : 1;
}

int ownershipChecks() {
    int failed = 0;
    unsigned char frame[maxFrame];
    unsigned char ip[] = {0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x05, 0x00, 0x01, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00};
    int len = 12 + sizeof(ip);
    memset(frame, 0, 12);
    frame[5] = 1;
    frame[11] = 2;
    memcpy(&frame[12], ip, sizeof(ip));
    char *pot = "potroute4_%s %i 2.2.2.0/24 100 1.1.1.2 1 00000000000000000000000000000000 101 01 0 static 00000000";
    char *dels[] = {"myaddr4_del 2.2.2.0/24 -1 1", "droproute4_del 2.2.2.0/24 1", "route4_del 2.2.2.0/24 100 1.1.1.2 1 0"};
    char tmp[256];
    resetTables();
    commandTx = fmemopen(ansBuf, sizeof(ansBuf), "w");
    docmd("portvrf_add 0 1");
    docmd("portvrf_add 1 1");
    docmd("neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
    docmd("route4_add 0.0.0.0/0 100 1.1.1.2 1 0");
    docmd("potport_add 20 1 01");
    failed += ownershipCheck("covering route forwards plain ip", frame, len, 1, 0);
    int op = 21;
    for (unsigned int i = 0; i < sizeof(dels) / sizeof(dels[0]); i++) {
        snprintf(tmp, sizeof(tmp), pot, "add", op++);
        docmd(tmp);
        failed += ownershipCheck("potroute installed, frame leaves as pot", frame, len, 1, 1);
        long before = potOwnRefused;
        docmd(dels[i]);
        snprintf(tmp, sizeof(tmp), "%.20s on the potroute key refused, frame still pot", dels[i]);
        failed += ownershipCheck(tmp, frame, len, 1, 1);
        int grew = potOwnRefused == before + 1;
        printf("%s ownership: ownership-refused grew by one (%li)\n", grew ? "ok  " : "FAIL", potOwnRefused);
        if (!grew) failed++;
        snprintf(tmp, sizeof(tmp), pot, "del", op++);
        docmd(tmp);
        failed += ownershipCheck("potroute_del removes the potroute, the covering route applies", frame, len, 1, 0);
    }
    docmd("myaddr4_add 2.2.2.0/24 -1 1");
    failed += ownershipCheck("punt installed, frame to the cpu port", frame, len, 2, 0);
    long before = potOwnRefused;
    fflush(commandTx);
    long mark = ftell(commandTx);
    snprintf(tmp, sizeof(tmp), pot, "del", op++);
    docmd(tmp);
    fflush(commandTx);
    int ans = strstr(&ansBuf[mark], "fail ownership-refused") != NULL;
    printf("%s ownership: potroute4_del on the punt answered fail ownership-refused, counted (%li)\n", (ans && (potOwnRefused == before + 1)) ? "ok  " : "FAIL", potOwnRefused);
    if (!(ans && (potOwnRefused == before + 1))) failed++;
    failed += ownershipCheck("the punt stays, frame to the cpu port", frame, len, 2, 0);
    // a malformed potroute_del (short payload) keeps its validation answer, and its fail-closed
    // path removes the key's punt only when this process installed it
    before = potOwnRefused;
    fflush(commandTx);
    mark = ftell(commandTx);
    snprintf(tmp, sizeof(tmp), "potroute4_del %i 2.2.2.0/24 100 1.1.1.2 1 00000000000000000000000000000000 101 01 0 static 000000", op++);
    docmd(tmp);
    fflush(commandTx);
    ans = strstr(&ansBuf[mark], "fail bad-payload") != NULL;
    printf("%s ownership: malformed potroute4_del on the punt answered fail bad-payload, counted (%li)\n", (ans && (potOwnRefused == before + 1)) ? "ok  " : "FAIL", potOwnRefused);
    if (!(ans && (potOwnRefused == before + 1))) failed++;
    failed += ownershipCheck("the punt stays after the malformed potroute4_del, frame to the cpu port", frame, len, 2, 0);
    docmd("myaddr4_del 2.2.2.0/24 -1 1");
    failed += ownershipCheck("myaddr4_del removes the punt, the covering route applies", frame, len, 1, 0);
    fclose(commandTx);
    commandTx = stdout;
    return failed;
}

// the program for older kernels has no pot maps: it must refuse pot and punt the prefixes
int gatingChecks(char *krno) {
    struct bpf_object *obj = loadProg(krno);
    if (obj == NULL) {
        printf("skip gating: %s does not load here\n", krno);
        return -1;
    }
    int failed = 0;
    printf("%s gating: %s has no pot maps\n", potEnabled ? "FAIL" : "ok  ", krno);
    if (potEnabled) failed++;
    resetTables();
    commandTx = fmemopen(ansBuf, sizeof(ansBuf), "w");
    docmd("portvrf_add 0 1");
    docmd("potport_add 1 0 01");
    docmd("potroute4_add 7 2.2.2.0/24 100 1.1.1.2 1 00000000000000000000000000000000 101 01 0 static 00000000");
    fflush(commandTx);
    int ans = (strstr(ansBuf, "potstate potport 1 0 - - - fail no-pot") != NULL) && (strstr(ansBuf, "potstate potroute4 7 1 101 01 0 fail no-pot") != NULL);
    printf("%s gating: potport and potroute4 answered fail no-pot\n", ans ? "ok  " : "FAIL");
    if (!ans) failed++;
    struct route4_key rk;
    memset(&rk, 0, sizeof(rk));
    rk.vrf = 1;
    rk.bits = routes_bits + 24;
    rk.addr[0] = 2;
    rk.addr[1] = 2;
    rk.addr[2] = 2;
    struct routes_res rr;
    int punt = (bpf_map_lookup_elem(route4_fd, &rk, &rr) == 0) && (rr.cmd == 2);
    printf("%s gating: the refused potroute4 is punted\n", punt ? "ok  " : "FAIL");
    if (!punt) failed++;
    fclose(commandTx);
    commandTx = stdout;
    bpf_object__close(obj);
    return failed;
}

long profCnt(__u32 pid, int idx) {
    struct potprof_key k;
    memset(&k, 0, sizeof(k));
    k.vrf = 1;
    k.profile = pid;
    struct potprof_res r;
    if (bpf_map_lookup_elem(potprof_fd, &k, &r) != 0) return -1;
    switch (idx) {
    case 0:
        return r.pass;
    case 1:
        return r.fail;
    case 2:
        return r.route;
    case 3:
        return r.stale;
    case 4:
        return r.algmis;
    case 5: {
        struct potprot_key tk;
        memset(&tk, 0, sizeof(tk));
        tk.vrf = 1;
        memcpy(tk.rid, r.rid, sizeof(tk.rid));
        struct potprot_res tr;
        if (bpf_map_lookup_elem(potprot_fd, &tk, &tr) != 0) return 0;
        return tr.missing;
    }
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) err("usage: <vector file> <p4xdp_kern.bin> [<p4xdp_krno.bin>]");
    commandTx = stdout;
    int total = 0;
    int failed = 0;
    int skipped = 0;
    int gtFailed = 0;
    if (argc > 3) {
        gtFailed = gatingChecks(argv[3]);
        if (gtFailed > 0) failed += gtFailed;
    }
    if (loadProg(argv[2]) == NULL) err("error loading code");
    printf("loaded %s, proof of transit %s\n", argv[2], potEnabled ? "enabled" : "missing");
    if (!potEnabled) err("no pot maps in the program");
    int fbFailed = fallbackChecks();
    failed += fbFailed;
    int owFailed = ownershipChecks();
    failed += owFailed;
    FILE *fil = fopen(argv[1], "r");
    if (fil == NULL) err("error opening vectors");
    for (;;) {
        char *lin = NULL;
        size_t len = 0;
        if (getline(&lin, &len, fil) < 0) break;
        if (strncmp(lin, "poly ", 5) == 0) {
            int i, p;
            if (sscanf(lin, "poly %i %x", &i, &p) == 2 && i >= 0 && i < 64) polys[i] = p;
            free(lin);
            continue;
        }
        if (strncmp(lin, "vector ", 7) != 0) {
            free(lin);
            continue;
        }
        char name[128];
        sscanf(lin, "vector %127s", name);
        char role[32], alg[8], in[maxFrame * 2], out[maxFrame * 2];
        field(lin, "role", role, sizeof(role));
        field(lin, "alg", alg, sizeof(alg));
        field(lin, "in", in, sizeof(in));
        field(lin, "out", out, sizeof(out));
        resetTables();
        FILE *ans = fmemopen(ansBuf, sizeof(ansBuf), "w");
        commandTx = ans;
        char tmp[512];
        docmd("portvrf_add 0 1");
        docmd("portvrf_add 1 1");
        docmd("mplspack_add 0 1");
        docmd("mylabel4_add 16 1");
        docmd("neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        docmd("neigh6_add 101 1234::2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        for (int i = 1; i < 10; i++) {
            snprintf(tmp, sizeof(tmp), "polkaidx_add %i 1 100", i);
            docmd(tmp);
        }
        unsigned char frame[maxFrame];
        unsigned char got[maxFrame];
        int gotLen;
        memset(frame, 0, 12);
        frame[5] = 1;
        frame[11] = 2;
        int fs;
        total++;
        if (strcmp(role, "headend") == 0) {
            char rid[64], pid[16], pepoch[8], init[64];
            field(lin, "routeid", rid, sizeof(rid));
            field(lin, "pid", pid, sizeof(pid));
            field(lin, "pepoch", pepoch, sizeof(pepoch));
            field(lin, "init", init, sizeof(init));
            fs = unhex(in, &frame[12], maxFrame - 12);
            int ipv4 = (frame[12] == 0x08) && (frame[13] == 0x00);
            int ipv6 = (frame[12] == 0x86) && (frame[13] == 0xdd);
            if (!ipv4 && !ipv6) {
                printf("skip %s: inner %02x%02x is not routed by this runner\n", name, frame[12], frame[13]);
                skipped++;
                total--;
                fclose(ans);
                free(lin);
                continue;
            }
            if (ipv4) snprintf(tmp, sizeof(tmp), "potroute4_add 7 0.0.0.0/0 100 1.1.1.2 1 %s %s %s %s static %s", rid, pid, alg, pepoch, init);
            else snprintf(tmp, sizeof(tmp), "potroute6_add 7 ::/0 101 1234::2 1 %s %s %s %s static %s", rid, pid, alg, pepoch, init);
            docmd(tmp);
            fflush(ans);
            int okans = strstr(ansBuf, " ok\r\n") != NULL;
            int v = runFrame(frame, fs + 12, got, &gotLen);
            unsigned char exp[maxFrame];
            int es = unhex(out, exp, sizeof(exp));
            int good = okans && (v == 1) && (gotLen == es + 12);
            // the dataplane routes the inner packet, so the inner ttl and checksum and the polka ttl
            // differ from a locally originated java packet: compare as p4potvec does
            if (good && (memcmp(&got[12], &exp[0], 3) != 0)) good = 0;
            if (good && (memcmp(&got[12 + 4], &exp[4], 2 + 16 + 8 + 4) != 0)) good = 0;
            if (good) printf("ok   %s\n", name);
            else {
                failed++;
                printf("FAIL %s: answer=%s verdict=%i len=%i expected=%i\n", name, okans ? "ok" : "fail", v, gotLen, es + 12);
                if (gotLen > 0) {
                    printf("     got ");
                    for (int i = 12; i < gotLen; i++) printf("%02x", got[i]);
                    printf("\n     exp %s\n", out);
                }
            }
            fclose(ans);
            free(lin);
            continue;
        }
        char node[8], accept[32], pid[16], palg[8], pepoch[8], ppolicy[16], ppath[64], rid[64], ver[64], result[16], reason[32];
        field(lin, "node", node, sizeof(node));
        field(lin, "accept", accept, sizeof(accept));
        field(lin, "pid", pid, sizeof(pid));
        field(lin, "result", result, sizeof(result));
        field(lin, "reason", reason, sizeof(reason));
        snprintf(tmp, sizeof(tmp), "polkapoly_add 0 %i", polys[atoi(node) & 63]);
        docmd(tmp);
        snprintf(tmp, sizeof(tmp), "potport_add 1 0 %s", accept);
        docmd(tmp);
        char *exprsn = reason;
        if (strcmp(pid, "-") != 0) {
            field(lin, "palg", palg, sizeof(palg));
            field(lin, "pepoch", pepoch, sizeof(pepoch));
            field(lin, "ppolicy", ppolicy, sizeof(ppolicy));
            field(lin, "ppath", ppath, sizeof(ppath));
            field(lin, "routeid", rid, sizeof(rid));
            field(lin, "verifier", ver, sizeof(ver));
            // java never installs an unresolved profile or a profile that is off: the dataplane
            // does not know them and must drop the packet as for an unknown profile
            if ((strcmp(ppath, "-") == 0) || (strcmp(ppolicy, "off") == 0)) {
                if (strncmp(in, "88b5", 4) == 0) exprsn = "unknown-profile";
            } else {
                snprintf(tmp, sizeof(tmp), "potprof_add 3 1 %s %s %s %s %s %s", pid, palg, pepoch, ppolicy, rid, ver);
                docmd(tmp);
            }
        }
        docmd("myaddr4_add 0.0.0.0/0 -1 1");
        docmd("myaddr6_add ::/0 -1 1");
        fs = unhex(in, &frame[12], maxFrame - 12);
        int v = runFrame(frame, fs + 12, got, &gotLen);
        // the program's verdict, from what left it and its own counters
        char *gotres = "drop";
        char *gotrsn = "?";
        if (v == 1) gotres = "forward";
        if (v == 2) gotres = "deliver";
        if (v < 0) gotres = "error";
        __u32 k = 0;
        struct potport_res pp;
        memset(&pp, 0, sizeof(pp));
        bpf_map_lookup_elem(potport_fd, &k, &pp);
        __u32 pidn = strtoul(pid, NULL, 10);
        if (strcmp(gotres, "forward") == 0) gotrsn = "transit";
        else if (pp.ttl > 0) gotrsn = "ttl-expired";
        else if (pp.malformed > 0) gotrsn = "malformed";
        else if (pp.unsupported > 0) gotrsn = "unsupported";
        else if (pp.unknown > 0) gotrsn = "unknown-profile";
        else if ((strcmp(pid, "-") != 0) && (profCnt(pidn, 0) >= 0)) {
            if (profCnt(pidn, 0) > 0) gotrsn = "pass";
            else if (profCnt(pidn, 1) > 0) gotrsn = "fail";
            else if (profCnt(pidn, 2) > 0) gotrsn = "route-mismatch";
            else if (profCnt(pidn, 3) > 0) gotrsn = "stale-epoch";
            else if (profCnt(pidn, 4) > 0) gotrsn = "alg-mismatch";
            else if (profCnt(pidn, 5) > 0) gotrsn = "missing";
        }
        if ((strcmp(gotrsn, "?") == 0) && (in[0] == '8') && (in[3] == '2') && (strcmp(gotres, "deliver") == 0)) gotrsn = "plain";
        int good = (strcmp(gotres, result) == 0) && (strcmp(gotrsn, exprsn) == 0);
        if (good && (strcmp(gotres, "forward") == 0)) {
            unsigned char exp[maxFrame];
            int es = unhex(out, exp, sizeof(exp));
            good = (gotLen == es + 12) && (memcmp(&got[12], exp, es) == 0);
            if (!good) {
                printf("FAIL %s: forwarded bytes differ\n     got ", name);
                for (int i = 12; i < gotLen; i++) printf("%02x", got[i]);
                printf("\n     exp %s\n", out);
                failed++;
                fclose(ans);
                free(lin);
                continue;
            }
        }
        if (good) printf("ok   %s %s/%s\n", name, gotres, gotrsn);
        else {
            failed++;
            printf("FAIL %s: expected %s/%s, program %s/%s (verdict=%i)\n", name, result, exprsn, gotres, gotrsn, v);
        }
        fclose(ans);
        free(lin);
    }
    fclose(fil);
    commandTx = stdout;
    if (argc > 3) printf("pot gating: %s\n", gtFailed == 0 ? "ok" : (gtFailed < 0 ? "skipped" : "FAIL"));
    printf("pot fallback: %s\n", fbFailed == 0 ? "ok" : "FAIL");
    printf("pot ownership: %s\n", owFailed == 0 ? "ok" : "FAIL");
    printf("pot conformance (ebpf): %i vectors, %i failed, %i skipped\n", total, failed, skipped);
    return (failed > 0) || (total < 1);
}
