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
