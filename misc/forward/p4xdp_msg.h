int printCmds = 0;

void str2mac(__u8 *dst, char *src) {
    sscanf(src, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &dst[0], &dst[1], &dst[2], &dst[3], &dst[4], &dst[5]);
}

int str2key(char *str, unsigned char *key) {
    unsigned char buf[4];
    int s = 0;
    for (int i=0;;) {
        memcpy(&buf, &str[i], 2);
        buf[2] = 0;
        if (str[i] == 0) break;
        sscanf((char*)buf, "%hhx", &key[s]);
        s++;
        i += 2;
    }
    return s;
}

void crc16mktab(int *tab, int poly) {
    for (int o=0; o < 256; o++) {
        int v = o << 8;
        for (int i = 0; i < 8; i++) {
            v <<= 1;
            if ((v & 0x10000) != 0) {
                v ^= poly;
            }
        }
        tab[o] = v & 0xffff;
    }
}

// proof of transit messages (ADR-0006): the same strict validation as the c engine
// (p4emu_msg.h), nothing applied on error, one potstate answer per message

FILE *commandTx; // the answers and the counters share one stream, so lines never interleave
int potEnabled = 0; // the loaded program has the pot maps (p4xdp_kern, not p4xdp_krno)
int potport_fd = -1;
int potprof_fd = -1;
int potprot_fd = -1;

int potDec(char *str, long long max, long long *res) {
    int len = strlen(str);
    if ((len < 1) || (len > 10)) return 1;
    if ((len > 1) && (str[0] == '0')) return 1;
    long long v = 0;
    for (int i = 0; i < len; i++) {
        if ((str[i] < '0') || (str[i] > '9')) return 1;
        v = (v * 10) + (str[i] - '0');
    }
    if (v > max) return 1;
    *res = v;
    return 0;
}

int potHex(char *str, int len, unsigned char *res) {
    if ((len < 0) || ((int)strlen(str) != (len * 2))) return 1;
    for (int i = 0; i < len * 2; i++) {
        char c = str[i];
        int d;
        if ((c >= '0') && (c <= '9')) d = c - '0';
        else if ((c >= 'a') && (c <= 'f')) d = c - 'a' + 10;
        else return 1;
        if ((i & 1) == 0) res[i / 2] = d << 4;
        else res[i / 2] |= d;
    }
    return 0;
}

int potAlgStr(char *str) {
    unsigned char b[1];
    if (potHex(str, 1, b) != 0) return -1;
    return b[0];
}

// body length of an algorithm id, -1 if unknown (ADR-0001)
int potBodyLenU(int alg) {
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

// algorithms the ebpf program implements
int potImplementedU(int alg) {
    return (alg == 0x01) || (alg == 0x02);
}

void potState(char *table, char *op, char *k1, char *k2, char *k3, char *k4, char *err) {
    if (err == NULL) fprintf(commandTx, "potstate %s %s %s %s %s %s ok\r\n", table, op, k1, k2, k3, k4);
    else fprintf(commandTx, "potstate %s %s %s %s %s %s fail %s\r\n", table, op, k1, k2, k3, k4, err);
    fflush(commandTx);
}

// validate the common fields of potprof and potroute: vrf profile alg epoch
char* potKeyCheck(char *vrf, char *prof, char *alg, char *epoch, long long *v, long long *p, int *a, long long *e) {
    if (potDec(vrf, 4294967295LL, v) != 0) return "bad-vrf";
    if ((potDec(prof, 4294967295LL, p) != 0) || (*p < 1)) return "bad-profile";
    *a = potAlgStr(alg);
    if (*a < 0) return "bad-alg";
    if (!potImplementedU(*a)) return "unsupported-alg";
    if (potDec(epoch, 255, e) != 0) return "bad-epoch";
    return NULL;
}

// count the profiles that protect a routeid, by policy
void potProtUpdate(__u32 vrf, __u8 *rid, int enforce, int add) {
    struct potprot_key key;
    memset(&key, 0, sizeof(key));
    key.vrf = vrf;
    memcpy(key.rid, rid, sizeof(key.rid));
    struct potprot_res res;
    if (bpf_map_lookup_elem(potprot_fd, &key, &res) != 0) {
        if (add <= 0) return;
        memset(&res, 0, sizeof(res));
    }
    if (enforce) res.enforce += add;
    else res.monitor += add;
    if ((res.enforce <= 0) && (res.monitor <= 0)) {
        bpf_map_delete_elem(potprot_fd, &key);
        return;
    }
    if (bpf_map_update_elem(potprot_fd, &key, &res, BPF_ANY) != 0) warn("error setting entry");
}

void potReportCounters(FILE *commands) {
    if (!potEnabled) return;
    __u32 i = -1;
    __u32 o;
    struct potport_res prt;
    for (;;) {
        if (bpf_map_get_next_key(potport_fd, &i, &o) != 0) break;
        i = o;
        if (bpf_map_lookup_elem(potport_fd, &i, &prt) != 0) continue;
        fprintf(commands, "potport_cnt %i %li %li %li %li %li\r\n", i, (long)prt.transit, (long)prt.ttl, (long)prt.malformed, (long)prt.unsupported, (long)prt.unknown);
    }
    struct potprof_key fk;
    struct potprof_key fn;
    struct potprof_key *fp = NULL;
    struct potprof_res prf;
    for (;;) {
        if (bpf_map_get_next_key(potprof_fd, fp, &fn) != 0) break;
        fk = fn;
        fp = &fk;
        if (bpf_map_lookup_elem(potprof_fd, &fk, &prf) != 0) continue;
        struct potprot_key tk;
        memset(&tk, 0, sizeof(tk));
        tk.vrf = fk.vrf;
        memcpy(tk.rid, prf.rid, sizeof(tk.rid));
        struct potprot_res tr;
        long missing = 0;
        if (bpf_map_lookup_elem(potprot_fd, &tk, &tr) == 0) missing = tr.missing;
        fprintf(commands, "potprof_cnt %i %u %li %li %li %li %li %li 0\r\n", fk.vrf, (unsigned int)fk.profile, (long)prf.pass, (long)prf.fail, (long)prf.route, (long)prf.stale, (long)prf.algmis, missing);
    }
}



int setTxDev(int map, __u32 key, int dev, int prog) {
    if (dev < 1) return bpf_map_delete_elem(map, &key);
    struct bpf_devmap_val val;
    memset(&val, 0, sizeof(val));
    val.ifindex = dev;
    val.bpf_prog.fd = prog;
    return bpf_map_update_elem(map, &key, &val, BPF_ANY);
}


int neigh2iface(__u32 hop) {
    struct neigh_res neir;
    if (bpf_map_lookup_elem(neighs_fd, &hop, &neir) != 0) return 0;
    if (neir.cmd != 1) return 0;
    __u32 prt = neir.port;
    struct vrfp_res vrfp;
    if ((bpf_map_lookup_elem(vrf_port_fd, &prt, &vrfp) == 0) && (vrfp.sgtTag != 0)) return 0;
    struct vlan_res vlnr;
    if (bpf_map_lookup_elem(vlan_out_fd, &prt, &vlnr) == 0) prt = vlnr.port;
    if (prt >= dataPorts) return 0;
    return ifaceId[prt];
}


// rebuilds the replication table: the nth index of a vrf is bit n+1 of the crc
// shortcut: only ethernet and vlan neighbors get copies, extend mpolka_egress for bundles, sgt and tunnels
void mpolkaSync() {
    struct polidx_key keys[maxMpolka];
    int num = 0;
    struct polidx_key* prev = NULL;
    while ((num < maxMpolka) && (bpf_map_get_next_key(mpolidx_fd, prev, &keys[num]) == 0)) {
        prev = &keys[num];
        num++;
    }
    for (int i = 1; i < num; i++) {
        struct polidx_key cur = keys[i];
        int o = i;
        for (; (o > 0) && ((keys[o - 1].vrf > cur.vrf) || ((keys[o - 1].vrf == cur.vrf) && (keys[o - 1].idx > cur.idx))); o--) keys[o] = keys[o - 1];
        keys[o] = cur;
    }
    int prog = num > 0 ? mpolkaPrg_fd : -1;
    __u32 bit = 0;
    for (int i = 0; i < maxMpolka; i++) {
        struct mpolka_slot* slot = &mpolkaTab.slot[i];
        memset(slot, 0, sizeof(*slot));
        if (i >= num) continue;
        bit = ((i > 0) && (keys[i - 1].vrf == keys[i].vrf)) ? bit + 1 : 1;
        struct polidx_res poli;
        if (bpf_map_lookup_elem(mpolidx_fd, &keys[i], &poli) != 0) continue;
        slot->vrf = keys[i].vrf;
        slot->idx = keys[i].idx;
        slot->mask = bit < 16 ? 1 << bit : 0;
        slot->nexthop = poli.nexthop;
        slot->dev = neigh2iface(poli.nexthop);
        if (slot->dev == 0) warn("mpolka neighbor not supported");
    }
    if (prog >= 0) for (int i = 0; i <= maxPorts; i++) if ((i < dataPorts) || (i == maxPorts)) {
        if (setTxDev(txdevs_fd, i, ifaceId[i < dataPorts ? i : cpuPort], prog) != 0) warn("error setting entry");
    }
    __u32 zero = 0;
    if (bpf_map_update_elem(mpolkaTab_fd, &zero, &mpolkaTab, BPF_ANY) != 0) warn("error setting entry");
    for (int i = 0; i < maxMpolka; i++) setTxDev(mpolkaDev_fd, i, mpolkaTab.slot[i].dev, prog);
    setTxDev(mpolkaDev_fd, maxMpolka, num > 0 ? ifaceId[cpuPort] : 0, prog);
}


void doStatPolka(FILE *commands, int map, char* name) {
    struct polidx_key cur;
    struct polidx_key nxt;
    struct polidx_res res;
    if (bpf_map_get_next_key(map, NULL, &nxt) != 0) return;
    do {
        cur = nxt;
        memset(&res, 0, sizeof(res));
        if (bpf_map_lookup_elem(map, &cur, &res) != 0) continue;
        fprintf(commands, "%s %i %i %li %li\r\n", name, cur.vrf, cur.idx, (long)res.pack, (long)res.byte);
    } while (bpf_map_get_next_key(map, &cur, &nxt) == 0);
}


void doStatRound(FILE *commands, int round) {
    __u32 i = 1;
    __u32 o = 10;
    if (bpf_map_update_elem(cpu_port_fd, &i, &o, BPF_ANY) != 0) err("error setting cpuport");
    if ((round % 10) != 0) return;
    struct port_res prt1;
    struct port_res prt2;
    i = -1;
    for (;;) {
        if (bpf_map_get_next_key(tx_ports_fd, &i, &o) != 0) break;
        i = o;
        struct port_res* prtp = &prt2;
        if (bpf_map_lookup_elem(tx_ports_fd, &i, prtp) != 0) continue;
        i = prt2.idx;
        prtp = &prt1;
        if (bpf_map_lookup_elem(rx_ports_fd, &i, prtp) != 0) continue;
        i = o;
        fprintf(commands, "state %i 1\r\n", i);
        fprintf(commands, "counter %i %li %li %li %li 0 0\r\n", i, (long)prt1.pack, (long)prt1.byte, (long)prt2.pack, (long)prt2.byte);
    }
    struct bundle_res bunr;
    i = -1;
    for (;;) {
        if (bpf_map_get_next_key(bundles_fd, &i, &o) != 0) break;
        i = o;
        struct bundle_res* bunp = &bunr;
        if (bpf_map_lookup_elem(bundles_fd, &i, bunp) != 0) continue;
        fprintf(commands, "counter %i 0 0 %li %li 0 0\r\n", i, (long)bunp->pack, (long)bunp->byte);
    }
    // every second: the pot tables are small and the controller shows them as verdicts
    potReportCounters(commands);
    if ((round % 150) != 0) {
        fflush(commands);
        return;
    }
    struct label_res labr;
    i = -1;
    for (;;) {
        if (bpf_map_get_next_key(labels_fd, &i, &o) != 0) break;
        i = o;
        struct label_res* labp = &labr;
        if (bpf_map_lookup_elem(labels_fd, &i, labp) != 0) continue;
        fprintf(commands, "mpls_cnt %i %li %li\r\n", i, (long)labp->pack, (long)labp->byte);
    }
    doStatPolka(commands, polidx_fd, "polka_cnt");
    if (mpolkaTab_fd >= 0) doStatPolka(commands, mpolidx_fd, "mpolka_cnt");
    fflush(commands);
}



// ownership of a route key (ADR-0009 section 3): a potroute is removed only by potroute_del, and
// potroute_del never removes a punt; any other delete on such a key is refused, counted and
// logged (Java never sends one: a regression detector). The lpm trie maps cannot return the
// entry of an exact key, so the kind of every key holding a potroute (11) or a punt (2) is kept
// here, by map and key
struct potOwn_entry {
    int fd;
    int len;
    unsigned char key[sizeof(struct route6_key)];
    int cmd;
};

struct potOwn_entry *potOwnTab = NULL;
int potOwnNum = 0;
int potOwnMax = 0;
long potOwnRefused = 0;

int potOwnIdx(int fd, void *key, int len) {
    for (int i = 0; i < potOwnNum; i++) {
        if ((potOwnTab[i].fd == fd) && (potOwnTab[i].len == len) && (memcmp(potOwnTab[i].key, key, len) == 0)) return i;
    }
    return -1;
}

void potOwnPut(int fd, void *key, int len, int cmd) {
    int i = potOwnIdx(fd, key, len);
    if ((cmd != 2) && (cmd != 11) && (cmd != 102)) {
        if (i < 0) return;
        potOwnNum--;
        potOwnTab[i] = potOwnTab[potOwnNum];
        return;
    }
    if (i >= 0) {
        potOwnTab[i].cmd = cmd;
        return;
    }
    if (potOwnNum >= potOwnMax) {
        int max = potOwnMax < 64 ? 64 : potOwnMax * 2;
        struct potOwn_entry *tab = realloc(potOwnTab, max * sizeof(struct potOwn_entry));
        if (tab == NULL) err("error allocating memory");
        potOwnTab = tab;
        potOwnMax = max;
    }
    struct potOwn_entry *ntry = &potOwnTab[potOwnNum++];
    memset(ntry, 0, sizeof(*ntry));
    ntry->fd = fd;
    ntry->len = len;
    memcpy(ntry->key, key, len);
    ntry->cmd = cmd;
}

// 102: a punt this process installed itself for a refused potroute (fail closed, ADR-0006
// section 4); potroute_del removes it, as it removes the potroute it stands for
int potOwnWrong(int have, int kind) {
    if ((have == 11) && (kind != 11)) return 1;
    if ((have == 2) && (kind == 11)) return 1;
    return 0;
}

void potOwnLog(char *msg, int have) {
    potOwnRefused++;
    printf("pot: %s on a key holding %s refused, ownership-refused %li\n", msg, have == 11 ? "a potroute" : "a punt", potOwnRefused);
    fflush(stdout);
}

// delete a route: 1 if refused (the entry stays), -1 if the map failed, 0 if deleted
int routeDel(int fd, void *key, int len, int kind, char *msg) {
    int i = potOwnIdx(fd, key, len);
    if ((i >= 0) && potOwnWrong(potOwnTab[i].cmd, kind)) {
        potOwnLog(msg, potOwnTab[i].cmd);
        return 1;
    }
    potOwnPut(fd, key, len, 0);
    if (bpf_map_delete_elem(fd, key) != 0) return -1;
    return 0;
}

int routeSet(int fd, void *key, int len, struct routes_res *val) {
    if (bpf_map_update_elem(fd, key, val, BPF_ANY) != 0) return -1;
    potOwnPut(fd, key, len, val->cmd);
    return 0;
}

int doOneCommand(unsigned char* buf) {
    unsigned char buf2[1024];
    char* arg[128];
    int cnt;
    cnt = 0;
    arg[0] = (char*)&buf[0];
    __u32 i = 0;
    __u32 o = 0;
    for (;;) {
        if (cnt >= 128) break;
        switch (buf[i]) {
        case 0:
        case 10:
        case 13:
            o = 1;
            break;
        case ' ':
        case '/':
        case '_':
            buf[i] = 0;
            cnt++;
            arg[cnt] = (char*)&buf[i + 1];
            break;
        }
        if (o > 0) break;
        i++;
    }
    o = i;
    cnt++;
    buf[o] = 0;
    for (int i=cnt; i < 128; i++) arg[i]=(char*)&buf[o];
    if (printCmds != 0) {
        printf("rx: ");
        for (int i=0; i < cnt; i++) printf("'%s' ",arg[i]);
        printf("\n");
    }
    int del = strcmp(arg[1], "del");
    if (del != 0) del = 1;
    struct vrfp_res vrfp;
    memset(&vrfp, 0, sizeof(vrfp));
    vrfp.sgtSet = -1;
    struct vrfp_res* vrfr = &vrfp;
    struct neigh_res neir;
    memset(&neir, 0, sizeof(neir));
    struct route4_key rou4;
    memset(&rou4, 0, sizeof(rou4));
    struct route6_key rou6;
    memset(&rou6, 0, sizeof(rou6));
    struct routes_res rour;
    memset(&rour, 0, sizeof(rour));
    struct label_res labr;
    memset(&labr, 0, sizeof(labr));
    struct bridge_key brdk;
    memset(&brdk, 0, sizeof(brdk));
    struct bridge_res brdr;
    memset(&brdr, 0, sizeof(brdr));
    struct tunnel_res tunr;
    memset(&tunr, 0, sizeof(tunr));
    struct tunnel4_key tun4;
    memset(&tun4, 0, sizeof(tun4));
    struct tunnel6_key tun6;
    memset(&tun6, 0, sizeof(tun6));
    struct bundle_res bunn;
    memset(&bunn, 0, sizeof(bunn));
    struct bundle_res* bunr = &bunn;
    struct vlan_key vlnk;
    memset(&vlnk, 0, sizeof(vlnk));
    struct vlan_res vlnr;
    memset(&vlnr, 0, sizeof(vlnr));
    struct nsh_key nshk;
    memset(&nshk, 0, sizeof(nshk));
    struct nsh_res nshr;
    memset(&nshr, 0, sizeof(nshr));
    struct polidx_key polk;
    memset(&polk, 0, sizeof(polk));
    struct polidx_res poli;
    memset(&poli, 0, sizeof(poli));
    struct pppoe_key pppoe;
    memset(&pppoe, 0, sizeof(pppoe));
    struct polpol_res polp;
    memset(&polp, 0, sizeof(polp));
#ifdef HAVE_NOHW
    return 0;
#else
    if (strcmp(arg[0], "portvrf") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->vrf = atoi(arg[3]);
        vrfr->cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "sgtset") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->sgtSet = atoi(arg[3]);
        if (del == 0) vrfr->sgtSet = -1;
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "sgttag") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        if (del == 0) vrfr->sgtTag = 0;
        else vrfr->sgtTag = 1;
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "verify4") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->verify4 = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "verify6") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->verify6 = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "pmtud4in") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->pmtud4 = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "pmtud6in") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->pmtud6 = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "mplsttl4") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->pttl4 = atoi(arg[3]);
        if (vrfr->pttl4 == 0) vrfr->pttl4 = 0xff;
        else vrfr->pttl4 = 0;
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "mplsttl6") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->pttl6 = atoi(arg[3]);
        if (vrfr->pttl6 == 0) vrfr->pttl6 = 0xff;
        else vrfr->pttl6 = 0;
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "mplspack") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->mpls = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "nshpack") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->nsh = atoi(arg[3]);
        if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "loconnifc") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->label1 = atoi(arg[3]);
        vrfr->cmd = 4;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "loconnnei") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->label1 = atoi(arg[3]);
        vrfr->cmd = 5;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "nshconn") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->label1 = atoi(arg[3]);
        vrfr->label2 = atoi(arg[4]);
        vrfr->cmd = 6;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "xconnect") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->nexthop = atoi(arg[4]);
        vrfr->label1 = atoi(arg[5]);
        vrfr->label2 = atoi(arg[7]);
        vrfr->cmd = 3;
        o = atoi(arg[6]);
        labr.port = i;
        labr.cmd= 4;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(labels_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(labels_fd, &o, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "portbridge") == 0) {
        i = atoi(arg[2]);
        bpf_map_lookup_elem(vrf_port_fd, &i, vrfr);
        vrfr->bridge = atoi(arg[3]);
        vrfr->cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(vrf_port_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vrf_port_fd, &i, vrfr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgemac") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        brdr.port = atoi(arg[4]);
        brdr.cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "routedmac") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        brdr.nexthop = atoi(arg[4]);
        brdr.cmd = 3;
        if (del == 0) {
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgepckoudp4") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET, arg[4], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun4.srcAddr));
        tun4.trgPort = brdr.srcPort = atoi(arg[6]);
        tun4.srcPort = brdr.trgPort = atoi(arg[7]);
        brdr.nexthop = atoi(arg[8]);
        brdr.cmd = 4;
        brdr.cmd2 = 1;
        tun4.vrf = atoi(arg[9]);
        tunr.aclport = atoi(arg[10]);
        tun4.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 5;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgepckoudp6") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET6, arg[4], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun6.srcAddr));
        tun6.trgPort = brdr.srcPort = atoi(arg[6]);
        tun6.srcPort = brdr.trgPort = atoi(arg[7]);
        brdr.nexthop = atoi(arg[8]);
        brdr.cmd = 4;
        brdr.cmd2 = 2;
        tun6.vrf = atoi(arg[9]);
        tunr.aclport = atoi(arg[10]);
        tun6.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 5;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgevxlan4") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET, arg[4], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun4.srcAddr));
        brdr.nexthop = atoi(arg[6]);
        brdr.label1 = atoi(arg[7]);
        tun4.vrf = atoi(arg[8]);
        tunr.aclport = atoi(arg[9]);
        tun4.trgPort = brdr.srcPort = atoi(arg[10]);
        tun4.srcPort = brdr.trgPort = atoi(arg[11]);
        brdr.cmd = 5;
        brdr.cmd2 = 1;
        tun4.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 6;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgevxlan6") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET6, arg[4], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun6.srcAddr));
        brdr.nexthop = atoi(arg[6]);
        brdr.label1 = atoi(arg[7]);
        tun6.vrf = atoi(arg[8]);
        tunr.aclport = atoi(arg[9]);
        tun6.trgPort = brdr.srcPort = atoi(arg[10]);
        tun6.srcPort = brdr.trgPort = atoi(arg[11]);
        brdr.cmd = 5;
        brdr.cmd2 = 2;
        tun6.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 6;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgesreth4") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET, arg[4], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun4.srcAddr));
        brdr.nexthop = atoi(arg[6]);
        brdr.cmd = 6;
        brdr.cmd2 = 1;
        tun4.vrf = atoi(arg[7]);
        tunr.aclport = atoi(arg[8]);
        tun4.prot = IP_PROTOCOL_SRL2;
        tunr.cmd = 7;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgesreth6") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET6, arg[4], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun6.srcAddr));
        brdr.nexthop = atoi(arg[6]);
        brdr.cmd = 6;
        brdr.cmd2 = 2;
        tun6.vrf = atoi(arg[7]);
        tunr.aclport = atoi(arg[8]);
        tun6.prot = IP_PROTOCOL_SRL2;
        tunr.cmd = 7;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgevpls") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        brdr.nexthop = atoi(arg[5]);
        brdr.label1 = atoi(arg[6]);
        brdr.label2 = atoi(arg[7]);
        brdr.cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgelabel") == 0) {
        i = atoi(arg[3]);
        labr.port = atoi(arg[2]);
        labr.cmd = 5;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgesrv4") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET, arg[6], buf2);
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun6.srcAddr));
        brdr.nexthop = atoi(arg[5]);
        brdr.cmd = 6;
        brdr.cmd2 = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgesrv6") == 0) {
        brdk.id = atoi(arg[2]);
        str2mac(brdk.mac, arg[3]);
        inet_pton(AF_INET6, arg[6], buf2);
        memcpy(&brdr.srcAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&brdr.trgAddr, &buf2, sizeof(tun6.srcAddr));
        brdr.nexthop = atoi(arg[5]);
        brdr.cmd = 6;
        brdr.cmd2 = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(bridges_fd, &brdk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bridges_fd, &brdk, &brdr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "neigh4") == 0) {
        inet_pton(AF_INET, arg[3], buf2);
        rou4.vrf = atoi(arg[5]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + (sizeof(rou4.addr) * 8);
        rour.cmd = 1;
        i = rour.nexthop = atoi(arg[2]);
        str2mac(&neir.macs[0], arg[4]);
        str2mac(&neir.macs[6], arg[6]);
        neir.aclport = neir.port = atoi(arg[7]);
        neir.cmd = 1;
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &i) != 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &i, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "neigh6") == 0) {
        inet_pton(AF_INET6, arg[3], buf2);
        rou6.vrf = atoi(arg[5]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + (sizeof(rou6.addr) * 8);
        rour.cmd = 1;
        i = rour.nexthop = atoi(arg[2]);
        str2mac(&neir.macs[0], arg[4]);
        str2mac(&neir.macs[6], arg[6]);
        neir.aclport = neir.port = atoi(arg[7]);
        neir.cmd = 1;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &i) != 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &i, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "pwhenei4") == 0) {
        inet_pton(AF_INET, arg[3], buf2);
        rou4.vrf = atoi(arg[5]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + (sizeof(rou4.addr) * 8);
        rour.cmd = 1;
        i = rour.nexthop = atoi(arg[2]);
        str2mac(&neir.macs[0], arg[4]);
        str2mac(&neir.macs[6], arg[6]);
        neir.port = atoi(arg[7]);
        neir.aclport = atoi(arg[8]);
        str2mac(&neir.mac2[0], arg[9]);
        str2mac(&neir.mac2[6], arg[10]);
        neir.srcPort = atoi(arg[11]);
        neir.trgPort = atoi(arg[12]);
        neir.cmd = 7;
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &i) != 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &i, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "pwhenei6") == 0) {
        inet_pton(AF_INET6, arg[3], buf2);
        rou6.vrf = atoi(arg[5]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + (sizeof(rou6.addr) * 8);
        rour.cmd = 1;
        i = rour.nexthop = atoi(arg[2]);
        str2mac(&neir.macs[0], arg[4]);
        str2mac(&neir.macs[6], arg[6]);
        neir.port = atoi(arg[7]);
        neir.aclport = atoi(arg[8]);
        str2mac(&neir.mac2[0], arg[9]);
        str2mac(&neir.mac2[6], arg[10]);
        neir.srcPort = atoi(arg[11]);
        neir.trgPort = atoi(arg[12]);
        neir.cmd = 7;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &i) != 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &i, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "labsnei") == 0) {
        i = rour.nexthop = atoi(arg[2]);
        str2mac(&neir.macs[0], arg[3]);
        str2mac(&neir.macs[6], arg[5]);
        neir.port = atoi(arg[6]);
        neir.aclport = atoi(arg[7]);
        neir.sess = atoi(arg[8]);
        neir.trgPort = atoi(arg[9]);
        neir.srcPort = atoi(arg[10]);
        *((int*)&neir.srcAddr[0]) = atoi(arg[11]);
        *((int*)&neir.srcAddr[4]) = atoi(arg[12]);
        *((int*)&neir.srcAddr[8]) = atoi(arg[13]);
        *((int*)&neir.srcAddr[12]) = atoi(arg[14]);
        *((int*)&neir.trgAddr[0]) = atoi(arg[15]);
        *((int*)&neir.trgAddr[4]) = atoi(arg[16]);
        *((int*)&neir.trgAddr[8]) = atoi(arg[17]);
        *((int*)&neir.trgAddr[12]) = atoi(arg[18]);
        neir.cmd = 8;
        if (del == 0) {
            if (bpf_map_delete_elem(neighs_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(neighs_fd, &i, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "mysrv4") == 0) {
        inet_pton(AF_INET6, arg[3], buf2);
        rou6.vrf = atoi(arg[2]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + 128;
        rour.label1 = atoi(arg[4]);
        rour.cmd = 8;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "mysrv6") == 0) {
        inet_pton(AF_INET6, arg[3], buf2);
        rou6.vrf = atoi(arg[2]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + 128;
        rour.label1 = atoi(arg[4]);
        rour.cmd = 9;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bridgesrv") == 0) {
        inet_pton(AF_INET6, arg[4], buf2);
        rou6.vrf = atoi(arg[3]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + 128;
        rour.label1 = atoi(arg[2]);
        rour.cmd = 10;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "myaddr4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[5]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 2;
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "myaddr6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[5]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 2;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "route4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[6]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 1;
        rour.nexthop = atoi(arg[4]);
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "route6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[6]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 1;
        rour.nexthop = atoi(arg[4]);
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "labroute4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[6]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 3;
        rour.nexthop = atoi(arg[4]);
        rour.label1 = atoi(arg[7]);
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "labroute6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[6]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 3;
        rour.nexthop = atoi(arg[4]);
        rour.label1 = atoi(arg[7]);
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "vpnroute4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[6]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 4;
        rour.nexthop = atoi(arg[4]);
        rour.label1 = atoi(arg[7]);
        rour.label2 = atoi(arg[8]);
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "vpnroute6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[6]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 4;
        rour.nexthop = atoi(arg[4]);
        rour.label1 = atoi(arg[7]);
        rour.label2 = atoi(arg[8]);
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "droproute4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[4]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 5;
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "droproute6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[4]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.cmd = 5;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "potport") == 0) {
        long long op;
        long long port;
        long long algs = 0;
        char *err = NULL;
        if (!potEnabled) err = "no-pot";
        else if ((potDec(arg[2], 4294967295LL, &op) != 0) || (op < 1)) err = "bad-op";
        else if ((potDec(arg[3], maxPorts - 1, &port) != 0)) err = "bad-port";
        else if (arg[5][0] != 0) err = "bad-count";
        else {
            char *a = arg[4];
            int n = 0;
            for (;;) {
                char tmp[3];
                if ((a[0] == 0) || (a[1] == 0)) {
                    err = "bad-alg";
                    break;
                }
                tmp[0] = a[0];
                tmp[1] = a[1];
                tmp[2] = 0;
                int v = potAlgStr(tmp);
                if ((v < 0) || !potImplementedU(v)) {
                    err = "bad-alg";
                    break;
                }
                algs |= 1LL << (v & 63);
                n++;
                a += 2;
                if (a[0] == 0) break;
                if (a[0] != ',') {
                    err = "bad-alg";
                    break;
                }
                a++;
            }
            if ((err == NULL) && (n < 1)) err = "bad-alg";
        }
        potState("potport", arg[2], arg[3], "-", "-", "-", err);
        if (err != NULL) return 0;
        i = port;
        if (del == 0) {
            bpf_map_delete_elem(potport_fd, &i);
            return 0;
        }
        struct potport_res potp;
        if (bpf_map_lookup_elem(potport_fd, &i, &potp) != 0) memset(&potp, 0, sizeof(potp));
        potp.algs = algs;
        if (bpf_map_update_elem(potport_fd, &i, &potp, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "potprof") == 0) {
        long long op, vrf, prof, epoch;
        int alg = -1;
        char *err = NULL;
        unsigned char rid[16];
        unsigned char ver[16];
        if (!potEnabled) err = "no-pot";
        if ((err == NULL) && ((potDec(arg[2], 4294967295LL, &op) != 0) || (op < 1))) err = "bad-op";
        if (err == NULL) err = potKeyCheck(arg[3], arg[4], arg[5], arg[6], &vrf, &prof, &alg, &epoch);
        if ((err == NULL) && (strcmp(arg[7], "enforce") != 0) && (strcmp(arg[7], "monitor") != 0)) err = "bad-policy";
        if ((err == NULL) && (potHex(arg[8], 16, rid) != 0)) err = "bad-routeid";
        if ((err == NULL) && (potHex(arg[9], potBodyLenU(alg), ver) != 0)) err = "bad-payload";
        if ((err == NULL) && (arg[10][0] != 0)) err = "bad-count";
        potState("potprof", arg[2], arg[3], arg[4], arg[5], arg[6], err);
        if (err != NULL) return 0;
        struct potprof_key fk;
        memset(&fk, 0, sizeof(fk));
        fk.vrf = vrf;
        fk.profile = prof;
        struct potprof_res prf;
        int old = bpf_map_lookup_elem(potprof_fd, &fk, &prf) == 0;
        if (old) {
            potProtUpdate(fk.vrf, prf.rid, prf.enforce, -1);
            if (del == 0) {
                bpf_map_delete_elem(potprof_fd, &fk);
                return 0;
            }
        } else {
            if (del == 0) return 0;
            memset(&prf, 0, sizeof(prf));
        }
        prf.alg = alg;
        prf.epoch = epoch;
        prf.enforce = strcmp(arg[7], "enforce") == 0;
        memcpy(prf.rid, rid, sizeof(prf.rid));
        memcpy(prf.verifier, ver, sizeof(prf.verifier));
        if (bpf_map_update_elem(potprof_fd, &fk, &prf, BPF_ANY) != 0) warn("error setting entry");
        potProtUpdate(fk.vrf, prf.rid, prf.enforce, +1);
        return 0;
    }
    if ((strcmp(arg[0], "potroute4") == 0) || (strcmp(arg[0], "potroute6") == 0)) {
        int ipv4 = strcmp(arg[0], "potroute4") == 0;
        long long op, vrf = 0, prof, epoch, mask, hop;
        int alg = -1;
        char *err = NULL;
        unsigned char rid[16];
        unsigned char body[16];
        unsigned char adr[16];
        memset(body, 0, sizeof(body));
        memset(adr, 0, sizeof(adr));
        if ((potDec(arg[2], 4294967295LL, &op) != 0) || (op < 1)) err = "bad-op";
        if ((err == NULL) && (inet_pton(ipv4 ? AF_INET : AF_INET6, arg[3], adr) != 1)) err = "bad-prefix";
        if ((err == NULL) && (potDec(arg[4], ipv4 ? 32 : 128, &mask) != 0)) err = "bad-prefix";
        int pfxok = err == NULL;
        if ((err == NULL) && !potEnabled) err = "no-pot";
        if ((err == NULL) && (potDec(arg[5], 4294967295LL, &hop) != 0)) err = "bad-nexthop";
        if (err == NULL) err = potKeyCheck(arg[7], arg[9], arg[10], arg[11], &vrf, &prof, &alg, &epoch);
        if ((err == NULL) && (potHex(arg[8], 16, rid) != 0)) err = "bad-routeid";
        if ((err == NULL) && (strcmp(arg[12], "static") != 0)) err = "bad-mode";
        if ((err == NULL) && (potHex(arg[13], potBodyLenU(alg), body) != 0)) err = "bad-payload";
        if ((err == NULL) && (arg[14][0] != 0)) err = "bad-count";
        if ((err == NULL) && (del == 0)) {
            // potroute_del never removes a punt (ADR-0009 section 3)
            struct route6_key own;
            memset(&own, 0, sizeof(own));
            own.vrf = vrf;
            own.bits = routes_bits + mask;
            memcpy(own.addr, adr, ipv4 ? 4 : 16);
            int len = ipv4 ? sizeof(struct route4_key) : sizeof(struct route6_key);
            int i = potOwnIdx(ipv4 ? route4_fd : route6_fd, &own, len);
            if ((i >= 0) && potOwnWrong(potOwnTab[i].cmd, 11)) {
                potOwnLog(arg[0], potOwnTab[i].cmd);
                potState(arg[0], arg[2], arg[7], arg[9], arg[10], arg[11], "ownership-refused");
                return 0;
            }
        }
        potState(arg[0], arg[2], arg[7], arg[9], arg[10], arg[11], err);
        long long pvrf = vrf;
        if (err != NULL) {
            // fail closed (ADR-0006 section 4): a rejected route must not leave its prefix to a
            // less specific route, which would forward it as plain ip; an addition or change
            // punts the prefix to the controller (the java software path), a deletion removes it
            if ((pfxok == 0) || (potDec(arg[7], 4294967295LL, &pvrf) != 0)) return 0;
        }
        if (ipv4) {
            rou4.vrf = pvrf;
            memcpy(rou4.addr, adr, sizeof(rou4.addr));
            rou4.bits = routes_bits + mask;
        } else {
            rou6.vrf = pvrf;
            memcpy(rou6.addr, adr, sizeof(rou6.addr));
            rou6.bits = routes_bits + mask;
        }
        if (err != NULL) {
            rour.cmd = 2;
        } else {
            rour.cmd = 11;
            rour.nexthop = hop;
            memcpy(rour.srv, rid, sizeof(rour.srv));
            rour.potProf = prof;
            rour.potAlg = alg;
            rour.potEpoch = epoch;
            memcpy(rour.potBody, body, sizeof(rour.potBody));
        }
        int fd = ipv4 ? route4_fd : route6_fd;
        void *key = ipv4 ? (void*)&rou4 : (void*)&rou6;
        int len = ipv4 ? sizeof(rou4) : sizeof(rou6);
        if (del == 0) {
            // a refused potroute_del still never removes the controller's punt (ADR-0009 section 3)
            routeDel(fd, key, len, 11, arg[0]);
        } else {
            if (routeSet(fd, key, len, &rour) != 0) warn("error setting entry");
            else if (err != NULL) potOwnPut(fd, key, len, 102);
        }
        return 0;
    }
    if ((strcmp(arg[0], "polroute4") == 0) || (strcmp(arg[0], "mpolroute4") == 0)) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[6]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.nexthop = atoi(arg[4]);
        str2key(arg[7], rour.srv);
        rour.cmd = 6;
        rour.label1 = arg[0][0] == 'm';
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if ((strcmp(arg[0], "polroute6") == 0) || (strcmp(arg[0], "mpolroute6") == 0)) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[6]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.nexthop = atoi(arg[4]);
        str2key(arg[7], rour.srv);
        rour.cmd = 6;
        rour.label1 = arg[0][0] == 'm';
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "srvroute4") == 0) {
        inet_pton(AF_INET, arg[2], buf2);
        rou4.vrf = atoi(arg[6]);
        memcpy(rou4.addr, buf2, sizeof(rou4.addr));
        rou4.bits = routes_bits + atoi(arg[3]);
        rour.nexthop = atoi(arg[4]);
        inet_pton(AF_INET6, arg[7], buf2);
        memcpy(rour.srv, buf2, sizeof(rour.srv));
        rour.cmd = 7;
        if (del == 0) {
            if (routeDel(route4_fd, &rou4, sizeof(rou4), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route4_fd, &rou4, sizeof(rou4), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "srvroute6") == 0) {
        inet_pton(AF_INET6, arg[2], buf2);
        rou6.vrf = atoi(arg[6]);
        memcpy(rou6.addr, buf2, sizeof(rou6.addr));
        rou6.bits = routes_bits + atoi(arg[3]);
        rour.nexthop = atoi(arg[4]);
        inet_pton(AF_INET6, arg[7], buf2);
        memcpy(rour.srv, buf2, sizeof(rour.srv));
        rour.cmd = 7;
        if (del == 0) {
            if (routeDel(route6_fd, &rou6, sizeof(rou6), rour.cmd, arg[0]) < 0) warn("error removing entry");
        } else {
            if (routeSet(route6_fd, &rou6, sizeof(rou6), &rour) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "mylabel4") == 0) {
        i = atoi(arg[2]);
        labr.vrf = atoi(arg[3]);
        labr.ver = 4;
        labr.cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "mylabel6") == 0) {
        i = atoi(arg[2]);
        labr.vrf = atoi(arg[3]);
        labr.ver = 6;
        labr.cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "unlabel4") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.ver = 4;
        labr.cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "unlabel6") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.ver = 6;
        labr.cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "label4") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.swap = atoi(arg[5]);
        labr.ver = 4;
        labr.cmd = 3;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "label6") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.swap = atoi(arg[5]);
        labr.ver = 6;
        labr.cmd = 3;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "vpnlabel4") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.swap = atoi(arg[5]);
        labr.push = atoi(arg[6]);
        labr.ver = 4;
        labr.cmd = 6;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "vpnlabel6") == 0) {
        i = atoi(arg[2]);
        labr.nexthop = atoi(arg[3]);
        labr.swap = atoi(arg[5]);
        labr.push = atoi(arg[6]);
        labr.ver = 6;
        labr.cmd = 6;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "pwhelab") == 0) {
        i = atoi(arg[2]);
        labr.port = atoi(arg[3]);
        labr.cmd = 8;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "cpulabel") == 0) {
        i = atoi(arg[2]);
        labr.cmd = 7;
        if (del == 0) {
            if (bpf_map_delete_elem(labels_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(labels_fd, &i, &labr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "hairpin") == 0) {
        o = atoi(arg[2]);
        bunn.cmd = 2;
        __u32 p = atoi(arg[3]);
        for (int i = 0; i < 16; i++) bunn.out[i] = p;
        if (del == 0) {
            if (bpf_map_delete_elem(bundles_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(bundles_fd, &o, &bunn, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "portbundle") == 0) {
        o = atoi(arg[2]);
        if (del == 0) {
            if (bpf_map_delete_elem(bundles_fd, &o) != 0) warn("error removing entry");
            return 0;
        }
        bpf_map_update_elem(bundles_fd, &o, &bunn, BPF_NOEXIST);
        if (bpf_map_lookup_elem(bundles_fd, &o, bunr) != 0) err("error getting entry");
        i = atoi(arg[3]);
        bunr->out[i] = atoi(arg[4]);
        bunr->cmd = 1;
        if (bpf_map_update_elem(bundles_fd, &o, bunr, BPF_ANY) != 0) warn("error setting entry");
        return 0;
    }
    if (strcmp(arg[0], "portvlan") == 0) {
        i = atoi(arg[2]);
        o = atoi(arg[3]);
        vlnk.vlan = vlnr.vlan = atoi(arg[4]);
        vlnr.port = o;
        vlnk.port = o;
        if (del == 0) {
            if (bpf_map_delete_elem(vlan_in_fd, &vlnk) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(vlan_out_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vlan_in_fd, &vlnk, &i, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(vlan_out_fd, &i, &vlnr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "portqinq") == 0) {
        i = atoi(arg[2]);
        vlnk.vlan = vlnr.vlan = atoi(arg[6]);
        vlnr.vlan2 = atoi(arg[5]);
        vlnr.port = atoi(arg[3]);
        vlnr.port2 = vlnk.port = atoi(arg[4]);
        if (del == 0) {
            if (bpf_map_delete_elem(vlan_in_fd, &vlnk) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(vlan_out_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vlan_in_fd, &vlnk, &i, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(vlan_out_fd, &i, &vlnr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bundlevlan") == 0) {
        i = atoi(arg[4]);
        o = atoi(arg[2]);
        vlnk.vlan = atoi(arg[3]);
        vlnk.port = o;
        if (del == 0) {
            if (bpf_map_delete_elem(vlan_in_fd, &vlnk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vlan_in_fd, &vlnk, &i, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "bundleqinq") == 0) {
        i = atoi(arg[4]);
        o = atoi(arg[2]);
        vlnk.vlan = atoi(arg[3]);
        vlnk.port = o;
        if (del == 0) {
            if (bpf_map_delete_elem(vlan_in_fd, &vlnk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(vlan_in_fd, &vlnk, &i, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "nshifc") == 0) {
        nshk.sp = atoi(arg[2]);
        nshk.si = atoi(arg[3]);
        nshr.cmd = 1;
        nshr.port = atoi(arg[4]);
        str2mac(&nshr.macs[6], arg[5]);
        str2mac(&nshr.macs[0], arg[6]);
        nshr.trg = (atoi(arg[7]) << 8) | atoi(arg[8]);
        if (del == 0) {
            if (bpf_map_delete_elem(nsh_fd, &nshk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(nsh_fd, &nshk, &nshr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "nshnei") == 0) {
        nshk.sp = atoi(arg[2]);
        nshk.si = atoi(arg[3]);
        nshr.cmd = 3;
        nshr.port = atoi(arg[4]);
        nshr.trg = (atoi(arg[5]) << 8) | atoi(arg[6]);
        if (del == 0) {
            if (bpf_map_delete_elem(nsh_fd, &nshk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(nsh_fd, &nshk, &nshr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "nshloc") == 0) {
        nshk.sp = atoi(arg[2]);
        nshk.si = atoi(arg[3]);
        nshr.cmd = 2;
        nshr.vrf = atoi(arg[4]);
        if (del == 0) {
            if (bpf_map_delete_elem(nsh_fd, &nshk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(nsh_fd, &nshk, &nshr, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "polkaidx") == 0) {
        polk.idx = atoi(arg[2]);
        polk.vrf = atoi(arg[3]);
        poli.nexthop = atoi(arg[4]);
        if (del == 0) {
            if (bpf_map_delete_elem(polidx_fd, &polk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(polidx_fd, &polk, &poli, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "mpolkaidx") == 0) {
        if (mpolkaTab_fd < 0) return 0;
        polk.idx = atoi(arg[2]);
        polk.vrf = atoi(arg[3]);
        poli.nexthop = atoi(arg[4]);
        if (del == 0) {
            if (bpf_map_delete_elem(mpolidx_fd, &polk) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(mpolidx_fd, &polk, &poli, BPF_ANY) != 0) warn("error setting entry");
        }
        mpolkaSync();
        return 0;
    }
    // mpolkapoly always comes with the same polkapoly, so that table is used for both
    if (strcmp(arg[0], "polkapoly") == 0) {
        i = atoi(arg[2]);
        o = atoi(arg[3]);
        crc16mktab(polp.tab, o);
        polp.poly = o;
        if (del == 0) {
            if (bpf_map_delete_elem(polpol_fd, &i) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(polpol_fd, &i, &polp, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "pppoe") == 0) {
        neir.aclport = i = atoi(arg[2]);
        pppoe.port = atoi(arg[3]);
        pppoe.sess = atoi(arg[6]);
        o = atoi(arg[4]);
        neir.port = pppoe.port;
        neir.sess = pppoe.sess;
        neir.cmd = 2;
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[8]);
        if (del == 0) {
            if (bpf_map_delete_elem(pppoes_fd, &pppoe) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(pppoes_fd, &pppoe, &i, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "pppwhe") == 0) {
        neir.aclport = i = atoi(arg[2]);
        neir.port = atoi(arg[3]);
        pppoe.port = atoi(arg[4]);
        pppoe.sess = atoi(arg[7]);
        o = atoi(arg[5]);
        neir.sess = pppoe.sess;
        neir.cmd = 2;
        str2mac(&neir.macs[0], arg[8]);
        str2mac(&neir.macs[6], arg[9]);
        str2mac(&neir.mac2[0], arg[10]);
        str2mac(&neir.mac2[6], arg[11]);
        neir.srcPort = atoi(arg[12]);
        neir.trgPort = atoi(arg[13]);
        neir.cmd = 9;
        if (del == 0) {
            if (bpf_map_delete_elem(pppoes_fd, &pppoe) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(pppoes_fd, &pppoe, &i, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "gre4") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[6], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun4.srcAddr));
        tun4.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 3;
        neir.cmd2 = 1;
        tun4.srcPort = 0;
        tun4.trgPort = 0;
        tun4.prot = IP_PROTOCOL_GRE;
        tunr.cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "gre6") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[6], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun6.srcAddr));
        tun6.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 3;
        neir.cmd2 = 2;
        tun6.srcPort = 0;
        tun6.trgPort = 0;
        tun6.prot = IP_PROTOCOL_GRE;
        tunr.cmd = 1;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "l2tp4") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[6], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun4.srcAddr));
        tun4.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 4;
        neir.cmd2 = 1;
        neir.srcPort = tun4.trgPort = atoi(arg[10]);
        neir.trgPort = tun4.srcPort = atoi(arg[11]);
        neir.sess = atoi(arg[12]);
        tun4.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "l2tp6") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[6], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun6.srcAddr));
        tun6.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 4;
        neir.cmd2 = 2;
        neir.srcPort = tun6.trgPort = atoi(arg[10]);
        neir.trgPort = tun6.srcPort = atoi(arg[11]);
        neir.sess = atoi(arg[12]);
        tun6.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 2;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "l3tp4") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[6], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun4.srcAddr));
        tun4.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 5;
        neir.cmd2 = 1;
        tun4.trgPort = 0;
        tun4.srcPort = 0;
        neir.sess = atoi(arg[10]);
        tun4.prot = IP_PROTOCOL_L2TP;
        tunr.cmd = 3;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "l3tp6") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[6], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun6.srcAddr));
        tun6.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 5;
        neir.cmd2 = 2;
        tun6.trgPort = 0;
        tun6.srcPort = 0;
        neir.sess = atoi(arg[10]);
        tun6.prot = IP_PROTOCOL_L2TP;
        tunr.cmd = 3;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "gtp4") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET, arg[5], buf2);
        memcpy(&tun4.trgAddr, &buf2, sizeof(tun4.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun4.trgAddr));
        inet_pton(AF_INET, arg[6], buf2);
        memcpy(&tun4.srcAddr, &buf2, sizeof(tun4.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun4.srcAddr));
        tun4.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 6;
        neir.cmd2 = 1;
        neir.srcPort = tun4.trgPort = atoi(arg[10]);
        neir.trgPort = tun4.srcPort = atoi(arg[11]);
        neir.sess = atoi(arg[12]);
        tun4.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 4;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel4_fd, &tun4) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel4_fd, &tun4, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    if (strcmp(arg[0], "gtp6") == 0) {
        o = atoi(arg[2]);
        neir.aclport = tunr.aclport = atoi(arg[3]);
        neir.port = atoi(arg[4]);
        inet_pton(AF_INET6, arg[5], buf2);
        memcpy(&tun6.trgAddr, &buf2, sizeof(tun6.trgAddr));
        memcpy(&neir.srcAddr, &buf2, sizeof(tun6.trgAddr));
        inet_pton(AF_INET6, arg[6], buf2);
        memcpy(&tun6.srcAddr, &buf2, sizeof(tun6.srcAddr));
        memcpy(&neir.trgAddr, &buf2, sizeof(tun6.srcAddr));
        tun6.vrf = atoi(arg[8]);
        str2mac(&neir.macs[0], arg[7]);
        str2mac(&neir.macs[6], arg[9]);
        neir.cmd = 6;
        neir.cmd2 = 2;
        neir.srcPort = tun6.trgPort = atoi(arg[10]);
        neir.trgPort = tun6.srcPort = atoi(arg[11]);
        neir.sess = atoi(arg[12]);
        tun6.prot = IP_PROTOCOL_UDP;
        tunr.cmd = 4;
        if (del == 0) {
            if (bpf_map_delete_elem(tunnel6_fd, &tun6) != 0) warn("error removing entry");
            if (bpf_map_delete_elem(neighs_fd, &o) != 0) warn("error removing entry");
        } else {
            if (bpf_map_update_elem(tunnel6_fd, &tun6, &tunr, BPF_ANY) != 0) warn("error setting entry");
            if (bpf_map_update_elem(neighs_fd, &o, &neir, BPF_ANY) != 0) warn("error setting entry");
        }
        return 0;
    }
    return 0;
#endif
}