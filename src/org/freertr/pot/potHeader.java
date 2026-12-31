package org.freertr.pot;

import org.freertr.ifc.ifcPolka;
import org.freertr.pack.packHolder;

/**
 * proof of transit header codec, EtherType 0x88B5 (ADR-0001)
 *
 * layout, network byte order, offsets from the end of the ethernet header:
 * 0 polka version (must be 0), 1 ttl, 2 inner ethertype, 4 routeid (16
 * bytes), 20 pot version (4 bits) and flags (4 bits), 21 algorithm, 22 body
 * length, 23 epoch, 24 profile id (32 bits, never 0), 28 body. see
 * docs/research/pot/wire-format.md
 *
 * @author Everson
 */
public class potHeader {

    private potHeader() {
    }

    /**
     * ethertype
     */
    public final static int type = 0x88b5;

    /**
     * size of the polka part
     */
    public final static int polkaSize = ifcPolka.size;

    /**
     * size of the pot common header
     */
    public final static int commonSize = 8;

    /**
     * pot header version
     */
    public final static int version = 1;

    /**
     * crc4ever, crc-32c, pot0 zero
     */
    public final static int algCrc4ever = 0x01;

    /**
     * crc4ever, crc-32c, route bound seed
     */
    public final static int algCrc4everRb = 0x02;

    /**
     * pot-polka shamir, mersenne 2^31-1
     */
    public final static int algShamirM31 = 0x10;

    /**
     * pathsec, halfsiphash-2-4, 32 bit tag
     */
    public final static int algPathsecHsip = 0x20;

    /**
     * pathsec, siphash-2-4, 64 bit tag
     */
    public final static int algPathsecSip = 0x21;

    /**
     * pathsec, hmac-sha256, 64 bit tag
     */
    public final static int algPathsecHmac = 0x22;

    /**
     * pathsec, crc32 prototype reproduction, not secure
     */
    public final static int algPathsecCrc = 0x2f;

    /**
     * header parsed
     */
    public final static int resOk = 0;

    /**
     * header malformed or truncated
     */
    public final static int resMalformed = 1;

    /**
     * algorithm not supported
     */
    public final static int resUnsupported = 2;

    /**
     * get body size of an algorithm
     *
     * @param alg algorithm id
     * @return body size in bytes, -1 if unknown
     */
    public static int bodySize(int alg) {
        switch (alg) {
            case algCrc4ever:
            case algCrc4everRb:
                return 4;
            case algShamirM31:
            case algPathsecCrc:
                return 8;
            case algPathsecHsip:
                return 12;
            case algPathsecSip:
            case algPathsecHmac:
                return 16;
            default:
                return -1;
        }
    }

    /**
     * get full header size of an algorithm
     *
     * @param alg algorithm id
     * @return polka, common header and body size, -1 if unknown
     */
    public static int headerSize(int alg) {
        int i = bodySize(alg);
        if (i < 0) {
            return -1;
        }
        return polkaSize + commonSize + i;
    }

    /**
     * get result name
     *
     * @param res result code
     * @return name
     */
    public static String result2string(int res) {
        switch (res) {
            case resOk:
                return "ok";
            case resMalformed:
                return "malformed";
            case resUnsupported:
                return "unsupported";
            default:
                return "unknown=" + res;
        }
    }

    /**
     * parse the polka and pot headers, the packet is not changed on error
     *
     * @param pck packet, data starting after the ethertype
     * @return result code
     */
    public static int parseHeader(packHolder pck) {
        int avail = pck.dataSize();
        if (avail < polkaSize + commonSize) {
            return resMalformed;
        }
        if (pck.getByte(0) != 0) {
            return resMalformed;
        }
        int verFlags = pck.getByte(polkaSize + 0);
        if ((verFlags >>> 4) != version) {
            return resMalformed;
        }
        if ((verFlags & 0xf) != 0) {
            return resMalformed;
        }
        int alg = pck.getByte(polkaSize + 1);
        int len = bodySize(alg);
        if (len < 0) {
            return resUnsupported;
        }
        if (pck.getByte(polkaSize + 2) != len) {
            return resMalformed;
        }
        int prof = pck.msbGetD(polkaSize + 4);
        if (prof == 0) {
            return resMalformed;
        }
        if (avail < polkaSize + commonSize + len) {
            return resMalformed;
        }
        pck.NSHmdt = pck.getByte(0);
        pck.NSHttl = pck.getByte(1);
        pck.IPprt = pck.msbGetW(2);
        pck.NSHmdv = new byte[16];
        pck.getCopy(pck.NSHmdv, 0, 4, pck.NSHmdv.length);
        pck.POTalg = alg;
        pck.POTepoch = pck.getByte(polkaSize + 3);
        pck.POTprof = prof;
        pck.POTbody = new byte[len];
        pck.getCopy(pck.POTbody, 0, polkaSize + commonSize, len);
        pck.getSkip(polkaSize + commonSize + len);
        return resOk;
    }

    /**
     * fill in the proof of transit fields of a packet leaving the headend
     *
     * @param pck packet, routeid and ttl already set
     * @param alg algorithm id
     * @param epoch epoch of the profile
     * @param profile profile id, not 0
     * @param routeId routeid of the packet
     * @return false on success, true if the packet must be dropped
     */
    public static boolean prepareHeadend(packHolder pck, int alg, int epoch, int profile, byte[] routeId) {
        if (profile == 0) {
            return true;
        }
        byte[] body = potAlgorithm.headendBody(alg, profile, routeId);
        if (body == null) {
            return true;
        }
        pck.POTalg = alg;
        pck.POTepoch = epoch;
        pck.POTprof = profile;
        pck.POTbody = body;
        return false;
    }

    /**
     * create the polka and pot headers from the packet fields
     *
     * @param pck packet
     * @return false on success, true on error
     */
    public static boolean createHeader(packHolder pck) {
        int len = bodySize(pck.POTalg);
        if (len < 0) {
            return true;
        }
        if (pck.POTbody.length != len) {
            return true;
        }
        if (pck.NSHmdt != 0) {
            return true;
        }
        if (pck.POTprof == 0) {
            return true;
        }
        if (pck.NSHmdv.length != 16) {
            return true;
        }
        pck.putByte(0, pck.NSHmdt);
        pck.putByte(1, pck.NSHttl);
        pck.msbPutW(2, pck.IPprt);
        pck.putCopy(pck.NSHmdv, 0, 4, pck.NSHmdv.length);
        pck.putByte(polkaSize + 0, version << 4);
        pck.putByte(polkaSize + 1, pck.POTalg);
        pck.putByte(polkaSize + 2, len);
        pck.putByte(polkaSize + 3, pck.POTepoch);
        pck.msbPutD(polkaSize + 4, pck.POTprof);
        pck.putCopy(pck.POTbody, 0, polkaSize + commonSize, len);
        pck.putSkip(polkaSize + commonSize + len);
        pck.merge2beg();
        return false;
    }

}
