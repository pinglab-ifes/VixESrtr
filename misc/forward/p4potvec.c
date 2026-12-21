// proof of transit conformance runner for the shared engine (ADR-0006 section 7)
// runs every record of a java golden vector file (docs/research/pot/golden-vectors.md)
// through the engine linked from p4full, configured only with common message api commands
//
// usage: p4potvec.bin <vector file>
// output: one line per vector, ok or FAIL with the difference, then a summary; exit 1 on failure

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "p4emu_hdr.h"

extern int punts;
extern FILE *commandTx;

#define maxFrame 4096

unsigned char outD[8][maxFrame];
int outS[8];
int outP[8];
int outN = 0;

int allocPack(void** scar, unsigned char **bufD, int bufS, void* ctx) {
    *scar = NULL;
    *bufD = malloc(bufS);
    return *bufD == NULL;
}

int sendPack(void* scar, unsigned char *bufD, int bufS, int port) {
    if (outN < 8) {
        int s = bufS;
        if (s > maxFrame) s = maxFrame;
        memcpy(outD[outN], bufD, s);
        outS[outN] = s;
        outP[outN] = port;
    }
    outN++;
    return 0;
}

void setMtu(int port, int mtu) {
}

void setState(int port, int sta) {
}

int getState(int port) {
    return 1;
}

void getStats(int port, unsigned char*buf, unsigned char*pre, int*len) {
}

void getXcvrs(int port, unsigned char*buf, unsigned char*pre, int*len) {
}

void err(char*buf) {
    printf("%s\n", buf);
    _exit(1);
}

char *field(char *line, char *key, char *res, int max) {
    char pat[64];
    snprintf(pat, sizeof(pat), " %s=", key);
    char *p = strstr(line, pat);
    if (p == NULL) return NULL;
    p += strlen(pat);
    int i = 0;
    while ((p[i] != 0) && (p[i] != ' ') && (p[i] != '\n') && (i < max - 1)) {
        res[i] = p[i];
        i++;
    }
    res[i] = 0;
    return res;
}

int unhex(char *s, unsigned char *buf, int max) {
    int n = strlen(s) / 2;
    if (n > max) return -1;
    for (int i = 0; i < n; i++) {
        if (sscanf(&s[i * 2], "%2hhx", &buf[i]) != 1) return -1;
    }
    return n;
}

// doOneCommand writes into its buffer (it splits the words in place): never pass a literal
void docmd(struct packetContext *ctx, const char *line) {
    char buf[1024];
    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    doOneCommand(ctx, (unsigned char*)buf);
}

void cmd(struct packetContext *ctx, char *fmt, char *a1, char *a2, char *a3, char *a4, char *a5, char *a6) {
    char buf[1024];
    snprintf(buf, sizeof(buf), fmt, a1, a2, a3, a4, a5, a6);
    doOneCommand(ctx, (unsigned char*)buf);
}

int polys[64];
char ansBuf[65536];

// counters of the engine after one packet, from its own report lines
long cnt(char *rep, char *pre, int idx) {
    char *p = strstr(rep, pre);
    if (p == NULL) return 0;
    p += strlen(pre);
    long v = 0;
    for (int i = 0; i <= idx; i++) {
        while (*p == ' ') p++;
        v = strtol(p, &p, 10);
    }
    return v;
}

extern void potReportCounters();
extern unsigned int potCrc32c(unsigned char *buf, int len);
extern unsigned int potHop(unsigned int prev, unsigned int node, int next);

// one ip packet from port 0 to dst, returns where it went: the port, -1 if dropped
// (ethertype at 12 tells whether the engine encapsulated it)
int sendIp(struct packetContext *ctx, int ipv6, unsigned char *dst) {
    unsigned char f[128];
    memset(f, 0, sizeof(f));
    f[5] = 1;
    f[11] = 2;
    int n;
    if (ipv6) {
        f[12] = 0x86;
        f[13] = 0xdd;
        f[14] = 0x60;
        f[19] = 8;
        f[20] = 17;
        f[21] = 64;
        f[22] = 0x12;
        f[23] = 0x34;
        f[37] = 9;
        memcpy(&f[38], dst, 16);
        n = 14 + 40 + 8;
    } else {
        f[12] = 0x08;
        f[14] = 0x45;
        f[17] = 28;
        f[22] = 64;
        f[23] = 17;
        f[26] = 1;
        f[27] = 1;
        f[28] = 1;
        f[29] = 9;
        memcpy(&f[30], dst, 4);
        unsigned int sum = 0;
        for (int i = 14; i < 34; i += 2) sum += (f[i] << 8) | f[i + 1];
        while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
        sum = ~sum & 0xffff;
        f[24] = sum >> 8;
        f[25] = sum & 0xff;
        n = 14 + 20 + 8;
    }
    outN = 0;
    punts = 10;
    memcpy(&ctx->bufD[preBuff], f, n);
    processDataPacket(ctx, n, 0);
    if (outN < 1) return -1;
    return outP[0];
}

// fail closed on a rejected potroute (ADR-0006 section 4): with a less specific route in place,
// a prefix whose potroute the engine refused must go to the controller, never out as plain ip
int fallbackChecks() {
    int failed = 0;
    for (int ipv6 = 0; ipv6 < 2; ipv6++) {
        initTables();
        struct packetContext ctx;
        ctx.stat = ifaceStat[0];
        initContext(&ctx);
        FILE *ans = fmemopen(ansBuf, sizeof(ansBuf), "w");
        commandTx = ans;
        char *v = ipv6 ? "6" : "4";
        unsigned char dst[16];
        inet_pton(ipv6 ? AF_INET6 : AF_INET, ipv6 ? "4321::203" : "2.2.2.203", dst);
        char *pfx = ipv6 ? "4321::203/128" : "2.2.2.203/32";
        char *hop = ipv6 ? "101 1234::2" : "100 1.1.1.2";
        char *rid = "00000000000000000000000080048000";
        char line[512];
        docmd(&ctx, "portvrf_add 0 1");
        docmd(&ctx, "portvrf_add 1 1");
        docmd(&ctx, "neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        docmd(&ctx, "neigh6_add 101 1234::2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        // the less specific route a refused potroute must not fall back to
        if (ipv6) docmd(&ctx, "route6_add 4321::/16 101 1234::2 1 1");
        else docmd(&ctx, "route4_add 2.2.0.0/16 100 1.1.1.2 1 1");
        struct {
            char *name;
            char *msg;
            int expect; // 1 out on port 1 as plain ip, 2 out on port 1 encapsulated, 3 to the cpu
        } step[] = {
            {"covering route forwards plain ip", NULL, 1},
            {"refused add (bad payload) punts", "potroute%s_add 11 %s %s 1 %s 101 01 0 static zz", 3},
            {"accepted add encapsulates", "potroute%s_add 12 %s %s 1 %s 101 01 0 static 00000000", 2},
            {"refused change (bad routeid) punts", "potroute%s_mod 13 %s %s 1 %s-x 101 01 0 static 00000000", 3},
            {"accepted change encapsulates", "potroute%s_mod 14 %s %s 1 %s 101 01 0 static 00000000", 2},
            {"refused change (unknown algorithm) punts", "potroute%s_mod 15 %s %s 1 %s 101 7f 0 static 00000000", 3},
            {"withdrawal leaves the covering route", "potroute%s_del 16 %s %s 1 %s 101 01 0 static 00000000", 1},
        };
        for (int i = 0; i < (int)(sizeof(step) / sizeof(step[0])); i++) {
            if (step[i].msg != NULL) {
                snprintf(line, sizeof(line), step[i].msg, v, pfx, hop, rid);
                docmd(&ctx, line);
            }
            int prt = sendIp(&ctx, ipv6, dst);
            int got = 0;
            if (prt == 1) got = ((outD[0][12] == 0x88) && (outD[0][13] == 0xb5)) ? 2 : 1;
            if (prt == cpuPort) got = 3;
            if (got == step[i].expect) printf("ok   fallback ipv%s: %s\n", v, step[i].name);
            else {
                failed++;
                printf("FAIL fallback ipv%s: %s: expected %i, got %i (port %i)\n", v, step[i].name, step[i].expect, got, prt);
            }
        }
        // a message too broken to name its prefix changes nothing
        snprintf(line, sizeof(line), "potroute%s_add 17 not-an-address %s 1 %s 101 01 0 static 00000000", v, hop, rid);
        docmd(&ctx, line);
        if (sendIp(&ctx, ipv6, dst) == 1) printf("ok   fallback ipv%s: unparsable prefix changes nothing\n", v);
        else {
            failed++;
            printf("FAIL fallback ipv%s: unparsable prefix changed the table\n", v);
        }
        fflush(ans);
        int fails = 0;
        for (char *q = ansBuf; (q = strstr(q, " fail ")) != NULL; q++) fails++;
        if (fails == 4) printf("ok   fallback ipv%s: 4 refusals answered fail\n", v);
        else {
            failed++;
            printf("FAIL fallback ipv%s: %i refusals answered fail, expected 4\n", v, fails);
        }
        fclose(ans);
        commandTx = stdout;
    }
    return failed;
}

// the pot headend must not write in front of the shell's headroom: an ipv4 frame arrives at
// offset preBuff, its ethertype ends at preBuff + 14; polka and pot (32 bytes for crc4ever),
// then ethernet and a vlan tag (18) must start at or after headMin
int headroomChecks() {
    int failed = 0;
    struct {
        char *name;
        int min;
        int expect; // 2 encapsulated, -1 dropped
    } step[] = {
        {"dpdk headroom (128 bytes) encapsulates", preBuff - 128, 2},
        {"headroom exactly enough encapsulates", preBuff + 14 - 32 - 18, 2},
        {"headroom one byte short drops", preBuff + 14 - 32 - 18 + 1, -1},
    };
    for (int i = 0; i < (int)(sizeof(step) / sizeof(step[0])); i++) {
        initTables();
        struct packetContext ctx;
        ctx.stat = ifaceStat[0];
        initContext(&ctx);
        FILE *ans = fmemopen(ansBuf, sizeof(ansBuf), "w");
        commandTx = ans;
        docmd(&ctx, "portvrf_add 0 1");
        docmd(&ctx, "portvrf_add 1 1");
        docmd(&ctx, "neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        docmd(&ctx, "potroute4_add 21 2.2.2.203/32 100 1.1.1.2 1 00000000000000000000000080048000 101 01 0 static 00000000");
        unsigned char dst[4] = {2, 2, 2, 203};
        headMin = step[i].min;
        int prt = sendIp(&ctx, 0, dst);
        headMin = minBuff;
        int got = -1;
        if ((prt == 1) && (outD[0][12] == 0x88) && (outD[0][13] == 0xb5)) got = 2;
        else if (prt >= 0) got = 0;
        if (got == step[i].expect) printf("ok   headroom: %s (frame start limit %i)\n", step[i].name, step[i].min);
        else {
            failed++;
            printf("FAIL headroom: %s: expected %i, got %i\n", step[i].name, step[i].expect, got);
        }
        fclose(ans);
        commandTx = stdout;
    }
    return failed;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) err("usage: <vector file>");
    FILE *fil = fopen(argv[1], "r");
    if (fil == NULL) err("error opening vectors");
    // the cpu port is one of the data ports (send2port ignores ports beyond dataPorts)
    dataPorts = 3;
    cpuPort = 2;
    initIface(0, "rx");
    initIface(1, "tx");
    initIface(2, "cpu");
    int total = 0;
    int failed = 0;
    int skipped = 0;
    initTables();
    unsigned int kat1 = potCrc32c((unsigned char*)"123456789", 9);
    unsigned int kat2 = potHop(0, 0x10003, 3);
    printf("%s crc-32c of 123456789 = %08x, expected e3069283\n", kat1 == 0xe3069283 ? "ok  " : "FAIL", kat1);
    printf("%s crc4ever hop(0, 0x10003, 3) = %08x, expected e7d5e38f\n", kat2 == 0xe7d5e38f ? "ok  " : "FAIL", kat2);
    if (kat1 != 0xe3069283) failed++;
    if (kat2 != 0xe7d5e38f) failed++;
    int fbFailed = fallbackChecks();
    failed += fbFailed;
    int hrFailed = headroomChecks();
    failed += hrFailed;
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
        initTables();
        struct packetContext ctx;
        ctx.stat = ifaceStat[0];
        initContext(&ctx);
        FILE *ans = fmemopen(ansBuf, sizeof(ansBuf), "w");
        commandTx = ans;
        char tmp[64];
        docmd(&ctx, "portvrf_add 0 1");
        docmd(&ctx, "portvrf_add 1 1");
        docmd(&ctx, "mplspack_add 0 1");
        docmd(&ctx, "mylabel4_add 16 1");
        docmd(&ctx, "neigh4_add 100 1.1.1.2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        docmd(&ctx, "neigh6_add 101 1234::2 00:00:00:00:00:02 1 00:00:00:00:00:01 1");
        for (int i = 1; i < 10; i++) {
            snprintf(tmp, sizeof(tmp), "%i", i);
            cmd(&ctx, "polkaidx_add %s 1 100", tmp, "", "", "", "", "");
        }
        unsigned char frame[maxFrame];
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
            if (ipv4) cmd(&ctx, "potroute4_add 7 0.0.0.0/0 100 1.1.1.2 1 %s %s %s %s static %s", rid, pid, alg, pepoch, init, "");
            else cmd(&ctx, "potroute6_add 7 ::/0 101 1234::2 1 %s %s %s %s static %s", rid, pid, alg, pepoch, init, "");
            fflush(ans);
            int okans = strstr(ansBuf, " ok\r\n") != NULL;
            outN = 0;
            punts = 10;
            memcpy(&ctx.bufD[preBuff], frame, fs + 12);
            processDataPacket(&ctx, fs + 12, 0);
            unsigned char exp[maxFrame];
            int es = unhex(out, exp, sizeof(exp));
            int good = okans && (outN == 1) && (outP[0] == 1) && (outS[0] == es + 12);
            // the engine routes the inner packet, so the inner ttl and checksum and the polka ttl differ
            // from a locally originated java packet: compare ethertype, routeid and the whole pot header
            // layout after the macs: 0-1 ethertype, 2 polka version, 3 ttl, 4-5 protocol, 6-21 routeid,
            // 22-29 pot common header, 30.. body: everything but the ttl and the inner packet must match
            if (good && (memcmp(&outD[0][12], &exp[0], 3) != 0)) good = 0;
            if (good && (memcmp(&outD[0][12 + 4], &exp[4], 2 + 16 + 8 + 4) != 0)) good = 0;
            if (good) printf("ok   %s\n", name);
            else {
                failed++;
                printf("FAIL %s: answer=%s sent=%i port=%i len=%i expected=%i\n", name, okans ? "ok" : "fail", outN, outN > 0 ? outP[0] : -1, outN > 0 ? outS[0] : 0, es + 12);
                if (outN > 0) {
                    printf("     got ");
                    for (int i = 12; i < outS[0]; i++) printf("%02x", outD[0][i]);
                    printf("\n     exp %s\n", out);
                }
            }
            fclose(ans);
            free(lin);
            continue;
        }
        char node[8], accept[32], pid[16], palg[8], pepoch[8], ppolicy[16], ppath[64], rid[64], ver[64], result[16], reason[32], next[8];
        field(lin, "node", node, sizeof(node));
        field(lin, "accept", accept, sizeof(accept));
        field(lin, "pid", pid, sizeof(pid));
        field(lin, "result", result, sizeof(result));
        field(lin, "reason", reason, sizeof(reason));
        field(lin, "next", next, sizeof(next));
        snprintf(tmp, sizeof(tmp), "%i", polys[atoi(node)]);
        cmd(&ctx, "polkapoly_add 0 %s", tmp, "", "", "", "", "");
        cmd(&ctx, "potport_add 1 0 %s", accept, "", "", "", "", "");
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
                char full[512];
                snprintf(full, sizeof(full), "potprof_add 3 1 %s %s %s %s %s %s", pid, palg, pepoch, ppolicy, rid, ver);
                docmd(&ctx, full);
            }
        }
        docmd(&ctx, "myaddr4_add 0.0.0.0/0 -1 1");
        docmd(&ctx, "myaddr6_add ::/0 -1 1");
        fs = unhex(in, &frame[12], maxFrame - 12);
        outN = 0;
        punts = 10;
        memcpy(&ctx.bufD[preBuff], frame, fs + 12);
        processDataPacket(&ctx, fs + 12, 0);
        fflush(ans);
        ansBuf[0] = 0;
        rewind(ans);
        potReportCounters();
        fflush(ans);
        // the engine's verdict, from what left the engine and its own counters
        char *gotres = "drop";
        char *gotrsn = "?";
        if ((outN > 0) && (outP[0] == 1)) gotres = "forward";
        if ((outN > 0) && (outP[0] == cpuPort)) gotres = "deliver";
        if (strcmp(gotres, "forward") == 0) gotrsn = "transit";
        else if (cnt(ansBuf, "potport_cnt 0", 1) > 0) gotrsn = "ttl-expired";
        else if (cnt(ansBuf, "potport_cnt 0", 2) > 0) gotrsn = "malformed";
        else if (cnt(ansBuf, "potport_cnt 0", 3) > 0) gotrsn = "unsupported";
        else if (cnt(ansBuf, "potport_cnt 0", 4) > 0) gotrsn = "unknown-profile";
        else if (strstr(ansBuf, "potprof_cnt") != NULL) {
            char pre[64];
            snprintf(pre, sizeof(pre), "potprof_cnt 1 %s", pid);
            if (cnt(ansBuf, pre, 0) > 0) gotrsn = "pass";
            else if (cnt(ansBuf, pre, 1) > 0) gotrsn = "fail";
            else if (cnt(ansBuf, pre, 2) > 0) gotrsn = "route-mismatch";
            else if (cnt(ansBuf, pre, 3) > 0) gotrsn = "stale-epoch";
            else if (cnt(ansBuf, pre, 4) > 0) gotrsn = "alg-mismatch";
            else if (cnt(ansBuf, pre, 5) > 0) gotrsn = "missing";
        }
        if ((strcmp(gotrsn, "?") == 0) && (in[0] == '8') && (in[3] == '2') && (strcmp(gotres, "deliver") == 0)) gotrsn = "plain";
        if ((strcmp(gotrsn, "?") == 0) && (in[0] == '8') && (in[3] == '2') && (strcmp(gotres, "drop") == 0) && (ctx.stat->packDr > 0)) gotrsn = "ttl-or-drop";
        // plain polka ttl expiry is punted by the engine (upstream behaviour), java drops it
        int good = (strcmp(gotres, result) == 0) && (strcmp(gotrsn, exprsn) == 0);
        if (good && (strcmp(gotres, "forward") == 0)) {
            unsigned char exp[maxFrame];
            int es = unhex(out, exp, sizeof(exp));
            good = (outS[0] == es + 12) && (memcmp(&outD[0][12], exp, es) == 0);
            if (!good) {
                printf("FAIL %s: forwarded bytes differ\n     got ", name);
                for (int i = 12; i < outS[0]; i++) printf("%02x", outD[0][i]);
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
            printf("FAIL %s: expected %s/%s, engine %s/%s (sent=%i port=%i dropped=%li)\n", name, result, exprsn, gotres, gotrsn, outN, outN > 0 ? outP[0] : -1, ctx.stat->packDr);
        }
        fclose(ans);
        free(lin);
    }
    fclose(fil);
    commandTx = stdout;
    printf("pot fallback: %s\n", fbFailed == 0 ? "ok" : "FAIL");
    printf("pot headroom: %s\n", hrFailed == 0 ? "ok" : "FAIL");
    printf("pot conformance: %i vectors, %i failed, %i skipped\n", total, failed, skipped);
    return (failed > 0) || (total < 1);
}
