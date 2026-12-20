package org.freertr.pot;

import java.util.ArrayList;
import java.util.List;
import org.freertr.pack.packHolder;
import org.freertr.util.bits;

/**
 * proof of transit self tests, run with "test pot header"
 *
 * @author Everson
 */
public class potTest {

    private potTest() {
    }

    private final static int[] allAlgs = {
        potHeader.algCrc4ever, potHeader.algCrc4everRb, potHeader.algShamirM31,
        potHeader.algPathsecHsip, potHeader.algPathsecSip, potHeader.algPathsecHmac,
        potHeader.algPathsecCrc
    };

    private final static byte[] payload = {(byte) 0xca, (byte) 0xfe, 0x45, 0x00};

    private int checks;

    private int fails;

    private final List<String> out = new ArrayList<String>();

    private void check(String name, boolean ok) {
        checks++;
        if (!ok) {
            fails++;
        }
        out.add((ok ? "ok   " : "FAIL ") + name);
    }

    private static packHolder fromBytes(byte[] buf, int len) {
        packHolder pck = new packHolder(true, true);
        pck.putCopy(buf, 0, 0, len);
        pck.putSkip(len);
        pck.merge2beg();
        return pck;
    }

    private static packHolder sample(int alg) {
        packHolder pck = fromBytes(payload, payload.length);
        pck.NSHmdt = 0;
        pck.NSHttl = 64;
        pck.IPprt = 0x800;
        pck.NSHmdv = new byte[16];
        for (int i = 0; i < pck.NSHmdv.length; i++) {
            pck.NSHmdv[i] = (byte) i;
        }
        pck.POTalg = alg;
        pck.POTepoch = 7;
        pck.POTprof = 100;
        pck.POTbody = new byte[Math.max(potHeader.bodySize(alg), 0)];
        for (int i = 0; i < pck.POTbody.length; i++) {
            pck.POTbody[i] = (byte) (0xd0 + i);
        }
        return pck;
    }

    private static byte[] encoded(int alg) {
        packHolder pck = sample(alg);
        if (potHeader.createHeader(pck)) {
            return new byte[0];
        }
        return pck.getCopy();
    }

    private int parseMod(int alg, int ofs, int val) {
        byte[] buf = encoded(alg);
        buf[ofs] = (byte) val;
        return potHeader.parseHeader(fromBytes(buf, buf.length));
    }

    private void header() {
        byte[] lay = encoded(potHeader.algCrc4ever);
        String exp = "00400800000102030405060708090a0b0c0d0e0f1001040700000064d0d1d2d3cafe4500";
        check("layout crc4ever: " + exp, exp.equals(bits.toHex(lay)));
        for (int alg : allAlgs) {
            String nam = String.format("alg 0x%02x", alg);
            byte[] buf = encoded(alg);
            check("roundtrip " + nam + " size " + potHeader.headerSize(alg),
                    buf.length == potHeader.headerSize(alg) + payload.length);
            packHolder pck = fromBytes(buf, buf.length);
            int res = potHeader.parseHeader(pck);
            packHolder org = sample(alg);
            boolean ok = res == potHeader.resOk;
            ok &= pck.NSHmdt == 0 && pck.NSHttl == 64 && pck.IPprt == 0x800;
            ok &= bits.toHex(pck.NSHmdv).equals(bits.toHex(org.NSHmdv));
            ok &= pck.POTalg == alg && pck.POTepoch == 7 && pck.POTprof == 100;
            ok &= bits.toHex(pck.POTbody).equals(bits.toHex(org.POTbody));
            ok &= bits.toHex(pck.getCopy()).equals(bits.toHex(payload));
            check("roundtrip " + nam + " fields and payload", ok);
            int hdr = potHeader.headerSize(alg);
            boolean trunc = true;
            for (int i = 0; i < hdr; i++) {
                packHolder cut = fromBytes(buf, i);
                trunc &= potHeader.parseHeader(cut) == potHeader.resMalformed;
                trunc &= cut.dataSize() == i;
            }
            check("TC-WF-1 " + nam + " truncated at every offset 0.." + (hdr - 1) + ": malformed, packet unchanged", trunc);
            int len = potHeader.bodySize(alg);
            check("TC-WF-2 " + nam + " body length +1 and -1: malformed",
                    parseMod(alg, potHeader.polkaSize + 2, len + 1) == potHeader.resMalformed
                    && parseMod(alg, potHeader.polkaSize + 2, len - 1) == potHeader.resMalformed);
        }
        boolean flags = true;
        for (int i = 1; i < 16; i++) {
            flags &= parseMod(potHeader.algCrc4ever, potHeader.polkaSize, (potHeader.version << 4) | i) == potHeader.resMalformed;
        }
        check("TC-WF-3 each non-zero flag value 1..15: malformed", flags);
        check("TC-WF-4 pot version 0 and 2: malformed",
                parseMod(potHeader.algCrc4ever, potHeader.polkaSize, 0x00) == potHeader.resMalformed
                && parseMod(potHeader.algCrc4ever, potHeader.polkaSize, 0x20) == potHeader.resMalformed);
        check("TC-WF-5 polka version 1 (mpolka) and 0x80: malformed",
                parseMod(potHeader.algCrc4ever, 0, 1) == potHeader.resMalformed
                && parseMod(potHeader.algCrc4ever, 0, 0x80) == potHeader.resMalformed);
        boolean unk = true;
        for (int a : new int[]{0x00, 0x03, 0x11, 0x2e, 0xff}) {
            unk &= parseMod(potHeader.algCrc4ever, potHeader.polkaSize + 1, a) == potHeader.resUnsupported;
        }
        check("TC-WF-6 unknown algorithms 0x00 0x03 0x11 0x2e 0xff: unsupported", unk);
        byte[] buf = encoded(potHeader.algCrc4ever);
        bits.msbPutD(buf, potHeader.polkaSize + 4, 0);
        check("TC-WF-7 profile id 0: malformed",
                potHeader.parseHeader(fromBytes(buf, buf.length)) == potHeader.resMalformed);
        packHolder bad = sample(0x03);
        boolean refuse = potHeader.createHeader(bad);
        bad = sample(potHeader.algCrc4ever);
        bad.POTbody = new byte[5];
        refuse &= potHeader.createHeader(bad);
        bad = sample(potHeader.algCrc4ever);
        bad.NSHmdt = 1;
        refuse &= potHeader.createHeader(bad);
        bad = sample(potHeader.algCrc4ever);
        bad.POTprof = 0;
        refuse &= potHeader.createHeader(bad);
        check("TC-WF-8 create refuses unknown algorithm, wrong body, polka version 1, profile 0", refuse);
        packHolder src = sample(potHeader.algShamirM31);
        packHolder cpy = src.copyBytes(true, true);
        boolean copy = cpy.POTalg == src.POTalg && cpy.POTepoch == src.POTepoch && cpy.POTprof == src.POTprof;
        copy &= bits.toHex(cpy.POTbody).equals(bits.toHex(src.POTbody));
        copy &= cpy.POTbody != src.POTbody;
        cpy.POTbody[0] = 0;
        copy &= src.POTbody[0] == (byte) 0xd0;
        check("packHolder copy: pot fields copied, body not shared", copy);
        src.clear();
        check("packHolder clear: pot fields reset",
                src.POTalg == 0 && src.POTepoch == 0 && src.POTprof == 0 && src.POTbody.length == 0);
    }

    /**
     * capabilities line of p4emu as of this version, without pot
     */
    private final static String legacyCaps = "packout punting copp acl nat vlan bundle bridge pppoe hairpin gre l2tp l3tp tmux route mpls vpls evpn eompls gretap pppoetap l2tptap l3tptap tmuxtap ipiptap ipsectap vxlan etherip eoip sreth ipip pckoudp srv6 pbr qos flwspc mroute duplab bier amt nsh racl inspect sgt vrfysrc gtp loconn tcpmss ttlset pmtud mpolka polka pwhe mgre pppwhe macsec ipsec openvpn wireguard";

    private void decide(String name, String caps, int alg, int pol, boolean ver, int want) {
        int got = potCapability.exportDecision(potCapability.parseTokens(caps), alg, pol, ver);
        check(name + ": " + potCapability.decision2string(got), got == want);
    }

    private void capability() {
        check("parse null line: no tokens", potCapability.parseTokens(null).isEmpty());
        java.util.TreeSet<String> ts = potCapability.parseTokens("  route   polka\r\n");
        check("parse spaces and line end: 2 tokens", (ts.size() == 2) && ts.contains("route") && ts.contains("polka"));
        ts = potCapability.parseTokens(legacyCaps);
        check("legacy p4emu line: polka present, no pot token", ts.contains("polka") && potCapability.potTokens(ts).isEmpty());
        java.util.TreeSet<String> toks = new java.util.TreeSet<String>();
        boolean named = true;
        for (int alg : allAlgs) {
            String t = potCapability.algToken(alg);
            named &= (t != null) && t.startsWith(potCapability.tokFramework + "-");
            if (t != null) {
                toks.add(t);
            }
        }
        check("algorithm tokens: 7 distinct pot-* names", named && (toks.size() == allAlgs.length));
        check("unknown algorithm 0x03: no token", potCapability.algToken(0x03) == null);
        String full = "route polka pot pot-crc4ever-crc32c pot-enforce pot-verify";
        int crc = potHeader.algCrc4ever;
        decide("off, legacy dataplane", legacyCaps, crc, potCapability.polOff, true, potCapability.decPlain);
        decide("off, pot dataplane", full, crc, potCapability.polOff, true, potCapability.decPlain);
        decide("monitor, legacy dataplane", legacyCaps, crc, potCapability.polMonitor, true, potCapability.decSoftware);
        decide("TC-CAP-gate rule: enforce, legacy dataplane", legacyCaps, crc, potCapability.polEnforce, true, potCapability.decDrop);
        decide("enforce, all tokens, verifier", full, crc, potCapability.polEnforce, true, potCapability.decExport);
        decide("monitor, profile token missing (shamir)", full, potHeader.algShamirM31, potCapability.polMonitor, true, potCapability.decSoftware);
        decide("enforce, profile token missing (shamir)", full, potHeader.algShamirM31, potCapability.polEnforce, true, potCapability.decDrop);
        decide("enforce, pot-enforce missing", "pot pot-crc4ever-crc32c pot-verify", crc, potCapability.polEnforce, true, potCapability.decDrop);
        decide("monitor, pot-enforce missing", "pot pot-crc4ever-crc32c pot-verify", crc, potCapability.polMonitor, true, potCapability.decExport);
        decide("enforce, pot-verify missing, verifier", "pot pot-crc4ever-crc32c pot-enforce", crc, potCapability.polEnforce, true, potCapability.decDrop);
        decide("enforce, pot-verify missing, transit", "pot pot-crc4ever-crc32c pot-enforce", crc, potCapability.polEnforce, false, potCapability.decExport);
        decide("enforce, framework token missing", "pot-crc4ever-crc32c pot-enforce pot-verify", crc, potCapability.polEnforce, true, potCapability.decDrop);
        decide("enforce, unknown algorithm 0x03", full, 0x03, potCapability.polEnforce, true, potCapability.decDrop);
        decide("monitor, unknown algorithm 0x03", full, 0x03, potCapability.polMonitor, true, potCapability.decSoftware);
    }

    /**
     * test the capability rule
     *
     * @return result lines, the last one is the summary
     */
    public static List<String> testCapability() {
        potTest t = new potTest();
        t.capability();
        t.out.add("pot capability: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    private static int crc32cBitwise(byte[] buf, int ofs, int len) {
        int crc = 0xffffffff;
        for (int i = ofs; i < ofs + len; i++) {
            crc ^= buf[i] & 0xff;
            for (int o = 0; o < 8; o++) {
                crc = (crc >>> 1) ^ (0x82f63b78 & -(crc & 1));
            }
        }
        return ~crc;
    }

    private void crc4ever() {
        byte[] chk = "123456789".getBytes();
        check("crc-32c check value of 123456789 = e3069283",
                potCrc4ever.crc32c(chk, 0, chk.length) == 0xe3069283);
        java.util.Random rnd = new java.util.Random(20261219L);
        boolean same = true;
        for (int i = 0; i < 64; i++) {
            byte[] buf = new byte[i];
            rnd.nextBytes(buf);
            same &= potCrc4ever.crc32c(buf, 0, buf.length) == crc32cBitwise(buf, 0, buf.length);
        }
        check("java.util.zip.CRC32C equals the bitwise reference, 64 random buffers", same);
        String lay = bits.toHex(potCrc4ever.hopInput(0x11223344, 0x10003, 0x0102));
        check("hop input layout nodeID(4) next(2) prev(4): " + lay, lay.equals("00010003010211223344"));
        byte[] hin = potCrc4ever.hopInput(0, 0x10003, 3);
        check("hop equals bitwise crc-32c of its input",
                potCrc4ever.hop(0, 0x10003, 3) == crc32cBitwise(hin, 0, hin.length));
        byte[] rid = new byte[16];
        for (int i = 0; i < rid.length; i++) {
            rid[i] = (byte) (0x80 + i);
        }
        check("seed crc4ever (0x01) is 0", potCrc4ever.seed(potHeader.algCrc4ever, 100, rid) == 0);
        byte[] sin = new byte[20];
        bits.msbPutD(sin, 0, 100);
        bits.byteCopy(rid, 0, sin, 4, rid.length);
        int rb = potCrc4ever.seed(potHeader.algCrc4everRb, 100, rid);
        check("seed crc4ever-rb (0x02) = crc-32c(profile || routeid): " + String.format("%08x", rb),
                rb == crc32cBitwise(sin, 0, sin.length));
        check("seed crc4ever-rb changes with the profile", rb != potCrc4ever.seed(potHeader.algCrc4everRb, 101, rid));
        boolean refused = false;
        try {
            potCrc4ever.seed(potHeader.algShamirM31, 100, rid);
        } catch (IllegalArgumentException e) {
            refused = true;
        }
        check("seed refuses a non crc4ever algorithm", refused);
        org.freertr.cry.cryHashCrcPoly[] co = org.freertr.ifc.ifcPolka.generatePolynomial(65536, 10);
        int r23 = potCrc4ever.reference(co, 0, new int[]{2, 3});
        check("reference path [2,3] (mpls-polka01) = hop(0, node 2, 3): " + String.format("%08x", r23),
                r23 == potCrc4ever.hop(0, co[2].intCoeff(), 3));
        int[] p = {1, 2, 3, 4};
        int fold = 0;
        for (int i = 0; i < p.length - 1; i++) {
            fold = potCrc4ever.hop(fold, co[p[i]].intCoeff(), p[i + 1]);
        }
        int r1234 = potCrc4ever.reference(co, 0, p);
        check("reference path [1,2,3,4] = hop by hop fold: " + String.format("%08x", r1234), r1234 == fold);
        check("egress only path [3] = seed", potCrc4ever.reference(co, rb, new int[]{3}) == rb);
        check("reordered path [2,1,3,4] gives another proof", potCrc4ever.reference(co, 0, new int[]{2, 1, 3, 4}) != r1234);
        check("skipped node [1,3,4] gives another proof", potCrc4ever.reference(co, 0, new int[]{1, 3, 4}) != r1234);
        check("added node [1,2,5,3,4] gives another proof", potCrc4ever.reference(co, 0, new int[]{1, 2, 5, 3, 4}) != r1234);
        int r234 = potCrc4ever.reference(co, 0, new int[]{2, 3, 4});
        check("reference path [2,3,4] (mpls-polkapot05 frames) = 9944875d: " + String.format("%08x", r234), r234 == 0x9944875d);
        int a = potCrc4ever.hop(0x01020304, co[2].intCoeff(), 3);
        int b = potCrc4ever.hop(0x0a0b0c0d, co[5].intCoeff(), 7);
        int c = potCrc4ever.hop(0x55aa55aa, co[8].intCoeff(), 1);
        int x = potCrc4ever.hop(0x01020304 ^ 0x0a0b0c0d ^ 0x55aa55aa, co[2].intCoeff() ^ co[5].intCoeff() ^ co[8].intCoeff(), 3 ^ 7 ^ 1);
        check("hop is affine over gf(2): hop(a)^hop(b)^hop(c) = hop(a^b^c), so proofs can be solved for", (a ^ b ^ c) == x);
        int[] paths = new int[1];
        int[] clash = new int[1];
        for (int egr = 1; egr < co.length; egr++) {
            java.util.Map<Integer, String> seen = new java.util.HashMap<Integer, String>();
            collisions(co, new int[]{egr}, 6, seen, paths, clash);
        }
        check("no proof collision among " + paths[0] + " simple paths of 2 to 6 nodes per egress, nodes 1-9, crc4ever (0x01): " + clash[0], clash[0] == 0);
    }

    private static void collisions(org.freertr.cry.cryHashCrcPoly[] co, int[] tail, int max, java.util.Map<Integer, String> seen, int[] paths, int[] clash) {
        if (tail.length > 1) {
            int prf = potCrc4ever.reference(co, 0, tail);
            String id = java.util.Arrays.toString(tail);
            paths[0]++;
            if (seen.put(prf, id) != null) {
                clash[0]++;
            }
        }
        if (tail.length >= max) {
            return;
        }
        for (int n = 1; n < co.length; n++) {
            boolean used = false;
            for (int i = 0; i < tail.length; i++) {
                used |= tail[i] == n;
            }
            if (used) {
                continue;
            }
            int[] nxt = new int[tail.length + 1];
            nxt[0] = n;
            System.arraycopy(tail, 0, nxt, 1, tail.length);
            collisions(co, nxt, max, seen, paths, clash);
        }
    }

    private static String field(String line, String key) {
        int i = line.indexOf(" " + key + "=");
        if (i < 0) {
            return null;
        }
        String r = line.substring(i + key.length() + 2);
        i = r.indexOf(" ");
        if (i < 0) {
            return r;
        }
        return r.substring(0, i);
    }

    private static String vector(List<String> lst, String name) {
        for (int i = 0; i < lst.size(); i++) {
            String s = lst.get(i);
            if (s.startsWith("vector " + name + " ")) {
                return s;
            }
        }
        return null;
    }

    private void expect(List<String> lst, String name, String result, String reason) {
        String v = vector(lst, name);
        String got = v == null ? "missing" : field(v, "result") + "/" + field(v, "reason");
        check("vector " + name + ": " + result + "/" + reason + " (got " + got + ")", got.equals(result + "/" + reason));
    }

    private void golden() {
        List<String> a = potVectors.generate("crc4ever");
        List<String> b = potVectors.generate("crc4ever");
        check("crc4ever vectors generated", a != null);
        if (a == null) {
            return;
        }
        check("generation is deterministic", a.equals(b));
        check("unknown family refused", potVectors.generate("nonsense") == null);
        check("not implemented algorithm refused: shamir-m31", potVectors.generate("shamir-m31") == null);
        check("single variant: crc4ever-crc32c-rb", potVectors.generate("crc4ever-crc32c-rb") != null);
        int cnt = 0;
        int bad = 0;
        for (int i = 0; i < a.size(); i++) {
            String s = a.get(i);
            if (!s.startsWith("vector ")) {
                continue;
            }
            cnt++;
            if (s.indexOf(" out=null") >= 0) {
                bad++;
            }
            if (s.startsWith("vector parse-") || s.startsWith("vector plain-") || (s.indexOf(" role=receive ") < 0)) {
                continue;
            }
            if (field(s, "result") == null) {
                bad++;
            }
        }
        check(cnt + " vectors, every one complete", (cnt > 50) && (bad == 0));
        String eg = vector(a, "v01-p1-egress-n4");
        check("v01 path 2 3 4: verifier 9944875d as in test pot crc4ever", (eg != null) && "9944875d".equals(field(eg, "verifier")));
        String f0 = "88b5003e0800000000000000000000004003fff0401c10010400000000659944875d" + potVectors.inner4;
        check("v01 path 2 3 4: egress input equals frame f0 of mpls-polkapot05", (eg != null) && f0.equals(field(eg, "in")));
        String eg2 = vector(a, "v01-p2-egress-n3");
        check("v01 path 2 3: verifier e7d5e38f as in mpls-polka01 with pot", (eg2 != null) && "e7d5e38f".equals(field(eg2, "verifier")));
        String h1 = vector(a, "v01-p1-headend");
        String h2 = vector(a, "v02-p1-headend");
        check("crc4ever-crc32c starts from 0", (h1 != null) && "00000000".equals(field(h1, "init")));
        check("crc4ever-crc32c-rb starts from crc-32c(profile || routeid)", (h2 != null) && !"00000000".equals(field(h2, "init")));
        String[] algs = {"01", "02"};
        String[] pths = {"p1-egress-n4", "p2-egress-n3", "p3-egress-n3"};
        for (int i = 0; i < algs.length; i++) {
            for (int o = 0; o < pths.length; o++) {
                expect(a, "v" + algs[i] + "-" + pths[o], "deliver", "pass");
            }
            String v = "v" + algs[i] + "-p1-";
            expect(a, v + "transit-n2", "forward", "transit");
            expect(a, v + "fail", "drop", "fail");
            expect(a, v + "fail-monitor", "deliver", "fail");
            expect(a, v + "route-mismatch", "drop", "route-mismatch");
            expect(a, v + "route-mismatch-monitor", "deliver", "route-mismatch");
            expect(a, v + "stale-epoch", "drop", "stale-epoch");
            expect(a, v + "alg-mismatch", "drop", "alg-mismatch");
            expect(a, v + "unresolved", "drop", "unresolved");
            expect(a, v + "disabled", "drop", "disabled");
            expect(a, v + "unknown-profile", "drop", "unknown-profile");
            expect(a, v + "ttl-expired-egress", "drop", "ttl-expired");
            expect(a, v + "not-accepted", "drop", "unsupported");
        }
        String[] mal = {"polka-version", "pot-version", "pot-flags", "body-length", "profile-zero", "truncated-common", "truncated-body", "truncated-polka"};
        for (int i = 0; i < mal.length; i++) {
            expect(a, "parse-" + mal[i], "drop", "malformed");
        }
        expect(a, "parse-algorithm-unknown", "drop", "unsupported");
        expect(a, "parse-ttl-expired-transit", "drop", "ttl-expired");
        expect(a, "plain-transit-n2", "forward", "transit");
        expect(a, "plain-protected-enforce", "drop", "missing");
        expect(a, "plain-protected-monitor", "deliver", "missing");
        expect(a, "plain-protected-off", "deliver", "plain");
        expect(a, "plain-unprotected", "deliver", "plain");
        expect(a, "plain-no-profile", "deliver", "plain");
    }

    private static int[] kats(String s) {
        String[] a = s.split(",");
        int[] r = new int[a.length];
        for (int i = 0; i < a.length; i++) {
            r[i] = Integer.parseInt(a[i]);
        }
        return r;
    }

    private static byte[] katBytes(String s) {
        if (s.equals("-")) {
            return new byte[0];
        }
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) {
            r[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return r;
    }

    private static String katHex(int v) {
        return String.format("%08x", v);
    }

    private void kat(List<String> lines) {
        org.freertr.cry.cryHashCrcPoly[] co = org.freertr.ifc.ifcPolka.generatePolynomial(65536, 10);
        int cnt = 0;
        for (int i = 0; i < lines.size(); i++) {
            String s = lines.get(i).trim();
            if ((s.length() < 1) || s.startsWith("#")) {
                continue;
            }
            String[] f = s.split(" ");
            String got;
            String exp = f[f.length - 1];
            cnt++;
            try {
                switch (f[0]) {
                    case "crc32c":
                        byte[] b = katBytes(f[1]);
                        got = katHex(potCrc4ever.crc32c(b, 0, b.length));
                        break;
                    case "poly":
                        got = Integer.toHexString(co[Integer.parseInt(f[1])].intCoeff());
                        break;
                    case "routeid":
                        got = bits.toHex(org.freertr.ifc.ifcPolka.encodeRouteIdUni(co, kats(f[1]))).toLowerCase();
                        break;
                    case "decode":
                        org.freertr.ifc.ifcPolka plk = new org.freertr.ifc.ifcPolka(null, Integer.parseInt(f[2]), 65536, 10);
                        packHolder pck = new packHolder(true, true);
                        pck.NSHmdv = katBytes(f[1]);
                        got = "" + plk.decodeRouteId(pck);
                        break;
                    case "hop":
                        got = katHex(potCrc4ever.hop((int) Long.parseLong(f[1], 16), Integer.parseInt(f[2], 16), Integer.parseInt(f[3])));
                        break;
                    case "proof":
                        int alg = Integer.parseInt(f[1], 16);
                        int prf = (int) Long.parseLong(f[2]);
                        int[] ids = kats(f[3]);
                        byte[] rid = org.freertr.ifc.ifcPolka.encodeRouteIdUni(co, ids);
                        String sd = katHex(potCrc4ever.seed(alg, prf, rid));
                        check("kat seed " + s, sd.equals(f[4]));
                        got = bits.toHex(potAlgorithm.egressExpected(alg, co, prf, rid, ids)).toLowerCase();
                        break;
                    default:
                        got = "unknown record";
                        break;
                }
            } catch (Exception e) {
                got = "exception " + e;
            }
            check("kat " + s + (got.equals(exp) ? "" : " (java " + got + ")"), got.equals(exp));
        }
        check("kat file has records: " + cnt, cnt > 0);
    }

    /**
     * check the independent mathematical vectors against the java code
     *
     * @param file name of the vector file
     * @return result lines
     */
    public static List<String> testKat(String file) {
        potTest t = new potTest();
        List<String> lines = bits.txt2buf(file);
        if (lines == null) {
            t.check("kat file readable: " + file, false);
        } else {
            t.kat(lines);
        }
        t.out.add("pot kat: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    private void conflicts() {
        byte[] r1 = new byte[16];
        byte[] r2 = new byte[16];
        r2[15] = 1;
        int[] p1 = {2, 3, 4};
        int[] p2 = {2, 4};
        check("routeid conflict: same routeid, different paths", potVerify.routeConflict(r1, p1, r1, p2));
        check("no routeid conflict: same routeid, same path (two profiles on one route)", !potVerify.routeConflict(r1, p1, r1, new int[]{2, 3, 4}));
        check("no routeid conflict: different routeids", !potVerify.routeConflict(r1, p1, r2, p2));
        check("no routeid conflict: the other profile is unresolved", !potVerify.routeConflict(r1, p1, null, null));
    }

    private void message() {
        byte[] rid = new byte[16];
        rid[15] = 0x1c;
        byte[] four = {1, 2, 3, 4};
        int crc = potHeader.algCrc4ever;
        int rb = potHeader.algCrc4everRb;
        int sh = potHeader.algShamirM31;
        check("potport encoding", "potport_add 7 3 01,02".equals(potMsg.encodePort(false, 7, 3, new int[]{crc, rb})));
        check("potport refused without algorithms", potMsg.encodePort(false, 7, 3, new int[0]) == null);
        check("potkey for crc4ever carries no payload", "potkey_add 8 1 101 01 0 -".equals(potMsg.encodeKey(false, 8, 1, 101, crc, 0, null)));
        check("potkey for crc4ever refuses a payload", potMsg.encodeKey(false, 8, 1, 101, crc, 0, four) == null);
        String prf = potMsg.encodeProf(false, 9, 1, -1, rb, 255, potCapability.polEnforce, rid, four);
        check("potprof encoding, largest profile and epoch: " + prf, "potprof_add 9 1 4294967295 02 255 enforce 0000000000000000000000000000001c 01020304".equals(prf));
        check("potprof delete", potMsg.encodeProf(true, 10, 1, 101, crc, 0, potCapability.polMonitor, rid, four).startsWith("potprof_del 10 "));
        check("potprof refused: profile 0", potMsg.encodeProf(false, 9, 1, 0, crc, 0, potCapability.polEnforce, rid, four) == null);
        check("potprof refused: epoch 256", potMsg.encodeProf(false, 9, 1, 101, crc, 256, potCapability.polEnforce, rid, four) == null);
        check("potprof refused: policy off is never installed", potMsg.encodeProf(false, 9, 1, 101, crc, 0, potCapability.polOff, rid, four) == null);
        check("potprof refused: routeid of 15 bytes", potMsg.encodeProf(false, 9, 1, 101, crc, 0, potCapability.polEnforce, new byte[15], four) == null);
        check("potprof refused: verifier of 3 bytes", potMsg.encodeProf(false, 9, 1, 101, crc, 0, potCapability.polEnforce, rid, new byte[3]) == null);
        check("potprof refused: shamir-m31 payload not defined yet", potMsg.encodeProf(false, 9, 1, 101, sh, 0, potCapability.polEnforce, rid, new byte[8]) == null);
        check("potroute tail", "101 01 0 static 00000000".equals(potMsg.encodeRouteTail(101, crc, 0, new byte[4])));
        check("potroute tail refused: shamir-m31 init not defined yet", potMsg.encodeRouteTail(101, sh, 0, new byte[8]) == null);
        check("decimal: 0", potMsg.parseDec("0", 255) == 0);
        check("decimal: 4294967295", potMsg.parseDec("4294967295", 0xffffffffL) == 0xffffffffL);
        String[] badDec = {"", "00", "07", "-1", "1a", "4294967296", "256"};
        for (int i = 0; i < badDec.length; i++) {
            check("decimal refused: '" + badDec[i] + "'", potMsg.parseDec(badDec[i], badDec[i].equals("256") ? 255 : 0xffffffffL) < 0);
        }
        check("hex: lowercase, exact length", potMsg.parseHex("01ab", 2) != null);
        check("hex refused: uppercase", potMsg.parseHex("01AB", 2) == null);
        check("hex refused: odd length", potMsg.parseHex("01a", 2) == null);
        check("hex refused: wrong length", potMsg.parseHex("01ab", 3) == null);
        check("payload valid: crc4ever potprof 4 bytes", potMsg.payloadValid(crc, potMsg.tabProf, "01020304"));
        check("payload refused: crc4ever potkey must be -", !potMsg.payloadValid(crc, potMsg.tabKey, "01020304") && potMsg.payloadValid(crc, potMsg.tabKey, "-"));
        check("payload refused: unknown algorithm", !potMsg.payloadValid(0x7f, potMsg.tabProf, "01020304"));
        potMsg.state ok = potMsg.parseState("potprof 9 1 101 01 0 ok");
        check("potstate ok", (ok != null) && ok.ok && (ok.op == 9) && ok.key.equals("1 101 01 0"));
        potMsg.state fl = potMsg.parseState("potprof 9 1 101 01 0 fail bad-payload table full");
        check("potstate fail with reason", (fl != null) && !fl.ok && fl.reason.equals("bad-payload table full"));
        check("potstate for a port", potMsg.parseState("potport 4 3 - - - ok") != null);
        String[] badSt = {"potprof 0 1 101 01 0 ok", "potprof 9 1 101 01 0 ok extra", "potprof 9 1 101 01 07 ok", "potprof 9 1 101 1 0 ok",
            "potprof 9 1 101 01 0 fail", "potprof 9 1 0 01 0 ok", "nosuch 9 1 101 01 0 ok", "potport 4 3 1 - - ok", "potprof 9 1 101 01 0 maybe", "potprof 9 1 101 01"};
        for (int i = 0; i < badSt.length; i++) {
            check("potstate refused: " + badSt[i], potMsg.parseState(badSt[i]) == null);
        }
        String k1 = potMsg.key(potMsg.tabProf, 0, 1, 101, crc, 1);
        String k2 = potMsg.key(potMsg.tabProf, 0, 1, 101, crc, 2);
        potInstall t = new potInstall();
        long o1 = t.send(potMsg.tabProf, k1, false, 0);
        check("pending is not installed", !t.installed(potMsg.tabProf, k1));
        check("ok installs", (t.ack(potMsg.parseState("potprof " + o1 + " " + k1 + " ok")) == potInstall.ackApplied) && t.installed(potMsg.tabProf, k1));
        check("a duplicate answer is stale and changes nothing", (t.ack(potMsg.parseState("potprof " + o1 + " " + k1 + " ok")) == potInstall.ackStale)
                && t.installed(potMsg.tabProf, k1));
        long o2 = t.send(potMsg.tabProf, k2, false, 10);
        check("epoch change: neither epoch installed until the answer", !t.installed(potMsg.tabProf, k1) && !t.installed(potMsg.tabProf, k2));
        check("epoch change: answer echoing the old epoch is a mismatch", t.ack(potMsg.parseState("potprof " + o2 + " " + k1 + " ok")) == potInstall.ackMismatch);
        check("epoch change: ok installs the new epoch only", (t.ack(potMsg.parseState("potprof " + o2 + " " + k2 + " ok")) == potInstall.ackApplied)
                && t.installed(potMsg.tabProf, k2) && !t.installed(potMsg.tabProf, k1));
        long o3 = t.send(potMsg.tabProf, k2, false, 20);
        long o4 = t.send(potMsg.tabProf, k2, false, 30);
        check("answer for an older operation is stale and changes nothing", (t.ack(potMsg.parseState("potprof " + o3 + " " + k2 + " ok")) == potInstall.ackStale)
                && !t.installed(potMsg.tabProf, k2));
        check("fail leaves it not installed, reason kept", (t.ack(potMsg.parseState("potprof " + o4 + " " + k2 + " fail bad-payload")) == potInstall.ackApplied)
                && !t.installed(potMsg.tabProf, k2) && t.get(potMsg.tabProf, k2).reason.equals("bad-payload"));
        check("unknown operation ignored", t.ack(potMsg.parseState("potprof 999 " + k2 + " ok")) == potInstall.ackUnknown);
        long o5 = t.send(potMsg.tabProf, k2, false, 100);
        check("no answer before the timeout: still pending", (t.expire(100 + 4999, 5000) == 0) && (t.get(potMsg.tabProf, k2).state == potInstall.stPending));
        check("no answer within the timeout: no-ack, not installed", (t.expire(100 + 5000, 5000) == 1) && !t.installed(potMsg.tabProf, k2)
                && (t.get(potMsg.tabProf, k2).state == potInstall.stNoAck));
        check("a late ok after no-ack installs nothing", (t.ack(potMsg.parseState("potprof " + o5 + " " + k2 + " ok")) != potInstall.ackApplied) && !t.installed(potMsg.tabProf, k2));
        long o6 = t.send(potMsg.tabProf, k2, false, 200);
        t.ack(potMsg.parseState("potprof " + o6 + " " + k2 + " ok"));
        long o7 = t.send(potMsg.tabProf, k2, true, 210);
        check("delete: not installed as soon as it is sent", !t.installed(potMsg.tabProf, k2));
        check("delete acknowledged", (t.ack(potMsg.parseState("potprof " + o7 + " " + k2 + " ok")) == potInstall.ackApplied)
                && (t.get(potMsg.tabProf, k2).state == potInstall.stDeleted));
        long o8 = t.send(potMsg.tabProf, k1, false, 300);
        t.ack(potMsg.parseState("potprof " + o8 + " " + k1 + " ok"));
        t.reset();
        check("reconnection: nothing installed", !t.installed(potMsg.tabProf, k1) && (t.get(potMsg.tabProf, k1) == null));
        check("reconnection: an answer from before is unknown", t.ack(potMsg.parseState("potprof " + o8 + " " + k1 + " ok")) == potInstall.ackUnknown);
        long o9 = t.send(potMsg.tabProf, k1, false, 400);
        check("reconnection: operation numbers keep increasing", o9 > o8);
        String kp = potMsg.key(potMsg.tabPort, 3, 0, 0, 0, 0);
        long op = t.send(potMsg.tabPort, kp, false, 500);
        check("potport tracked by port", (t.ack(potMsg.parseState("potport " + op + " " + kp + " ok")) == potInstall.ackApplied) && t.installed(potMsg.tabPort, kp));
        String kr = potMsg.key(potMsg.tabRoute4, 0, 1, 101, crc, 0);
        long r1 = t.send(potMsg.tabRoute4, kr, "2.2.2.203 32", false, 600);
        long r2 = t.send(potMsg.tabRoute4, kr, "2.2.2.204 32", false, 600);
        long stale = t.cntStale;
        check("potroute: two prefixes of one profile are two entries", (t.ack(potMsg.parseState("potroute4 " + r1 + " " + kr + " ok")) == potInstall.ackApplied)
                && (t.ack(potMsg.parseState("potroute4 " + r2 + " " + kr + " fail table-full")) == potInstall.ackApplied) && (t.cntStale == stale));
        check("potroute: each prefix keeps its own state", t.installed(potMsg.tabRoute4, kr, "2.2.2.203 32") && !t.installed(potMsg.tabRoute4, kr, "2.2.2.204 32")
                && t.get(potMsg.tabRoute4, kr, "2.2.2.204 32").reason.equals("table-full") && !t.installed(potMsg.tabRoute4, kr));
        long r3 = t.send(potMsg.tabRoute4, kr, "2.2.2.203 32", true, 610);
        check("potroute: deleting one prefix leaves the other", (t.ack(potMsg.parseState("potroute4 " + r3 + " " + kr + " ok")) == potInstall.ackApplied)
                && !t.installed(potMsg.tabRoute4, kr, "2.2.2.203 32") && (t.get(potMsg.tabRoute4, kr, "2.2.2.204 32").state == potInstall.stFailed));
        long r4 = t.send(potMsg.tabRoute4, kr, "2.2.2.205 32", false, 620);
        check("potroute: forgetting a prefix removes its entry only", (t.forget(potMsg.tabRoute4, 1, "2.2.2.205 32") == 1)
                && (t.get(potMsg.tabRoute4, kr, "2.2.2.205 32") == null) && (t.get(potMsg.tabRoute4, kr, "2.2.2.204 32") != null)
                && (t.forget(potMsg.tabRoute4, 2, "2.2.2.204 32") == 0));
        check("potroute: an answer for a forgotten prefix is stale", t.ack(potMsg.parseState("potroute4 " + r4 + " " + kr + " ok")) == potInstall.ackStale);
        check("counters: ok, fail, stale, unknown, mismatch, no-ack all counted",
                (t.cntOk > 0) && (t.cntFail > 0) && (t.cntStale > 0) && (t.cntUnknown > 0) && (t.cntMismatch > 0) && (t.cntNoAck > 0));
    }

    /**
     * test the common message api encoding and the acknowledgement tracker
     *
     * @return result lines
     */
    public static List<String> testMessage() {
        potTest t = new potTest();
        t.message();
        t.out.add("pot message: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    /**
     * test the golden vectors
     *
     * @return result lines
     */
    public static List<String> testGolden() {
        potTest t = new potTest();
        t.golden();
        t.out.add("pot golden: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    /**
     * test the crc4ever arithmetic
     *
     * @return result lines, the last one is the summary
     */
    public static List<String> testCrc4ever() {
        potTest t = new potTest();
        t.crc4ever();
        t.out.add("pot crc4ever: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    private static String shRun(org.freertr.cfg.cfgPotProf prf, int filter) {
        return String.join("/", prf.getShRun(filter));
    }

    private int apply(org.freertr.cfg.cfgPotProf prf, String line) {
        org.freertr.util.cmds cmd = new org.freertr.util.cmds("potprof", line);
        prf.doCfgStr(cmd);
        return cmd.barked;
    }

    private void profile() {
        String t = org.freertr.util.cmds.tabulator;
        org.freertr.cfg.cfgPotProf prf = new org.freertr.cfg.cfgPotProf("t");
        String def = "pot-profile t/" + t + "no description/" + t + "no id/" + t + "algorithm crc4ever-crc32c/"
                + t + "no vrf/" + t + "no path/" + t + "policy enforce/" + t + "epoch 0/" + t + "exit/!";
        check("defaults: " + shRun(prf, 0), shRun(prf, 0).equals(def));
        String[] good = {"description lab profile", "id 100", "algorithm crc4ever-crc32c-rb", "path 2.2.2.2 4321::3",
            "policy monitor", "epoch 7"};
        int bark = 0;
        for (String g : good) {
            bark += apply(prf, g);
        }
        String set = "pot-profile t/" + t + "description lab profile/" + t + "id 100/" + t + "algorithm crc4ever-crc32c-rb/"
                + t + "no vrf/" + t + "path 2.2.2.2 4321::3/" + t + "policy monitor/" + t + "epoch 7/" + t + "exit/!";
        check("set values: " + shRun(prf, 0), (bark == 0) && shRun(prf, 0).equals(set));
        check("state: id 100, algorithm 0x02, 2 hops, monitor, epoch 7", (prf.id == 100)
                && (prf.algorithm == potHeader.algCrc4everRb) && (prf.path.size() == 2)
                && (prf.policy == potCapability.polMonitor) && (prf.epoch == 7));
        String before = shRun(prf, 0);
        String[] bad = {"id 0", "id 4294967296", "id x", "algorithm shamir-m31", "algorithm nonsense", "policy strict",
            "epoch 256", "epoch x", "path 2.2.2.2 nonsense", "path", "vrf no-such-vrf-for-test", "unknown"};
        for (String b : bad) {
            int n = apply(prf, b);
            check("refused, unchanged: " + b, (n > 0) && shRun(prf, 0).equals(before));
        }
        check("id 4294967295 accepted, shown unsigned", (apply(prf, "id 4294967295") == 0)
                && prf.getShRun(0).contains(t + "id 4294967295"));
        String[] neg = {"no description", "no id", "no algorithm", "no path", "no policy", "no epoch", "no vrf"};
        bark = 0;
        for (String n : neg) {
            bark += apply(prf, n);
        }
        check("negations restore defaults", (bark == 0) && shRun(prf, 0).equals(def));
        check("filtered show hides defaults: " + shRun(prf, 1), shRun(prf, 1).equals("pot-profile t/" + t + "no id/"
                + t + "no vrf/" + t + "no path/" + t + "exit/!"));
        java.util.List<Integer> ids = new java.util.ArrayList<Integer>();
        check("resolve without vrf: no vrf", "no vrf".equals(prf.resolve(ids)) && ids.isEmpty());
        check("show line without vrf reports it", prf.getShow().endsWith("|no vrf"));
    }

    /**
     * test the profile configuration
     *
     * @return result lines, the last one is the summary
     */
    public static List<String> testProfile() {
        potTest t = new potTest();
        t.profile();
        t.conflicts();
        t.out.add("pot profile: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

    /**
     * test the header codec
     *
     * @return result lines, the last one is the summary
     */
    public static List<String> testHeader() {
        potTest t = new potTest();
        t.header();
        t.out.add("pot header: " + t.checks + " checks, " + t.fails + " failed");
        return t.out;
    }

}
