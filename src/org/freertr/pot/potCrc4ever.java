package org.freertr.pot;

import java.util.zip.CRC32C;
import org.freertr.cry.cryHashCrcPoly;
import org.freertr.util.bits;

/**
 * crc4ever proof of transit arithmetic (ADR-0003)
 *
 * each transit node updates the proof with PoT_i = CRC-32C(nodeID_i ||
 * next_i || PoT_i-1), big endian, 4 + 2 + 4 bytes; nodeID is the node's
 * polka polynomial and next is the decoded next node index. the egress does
 * not update, it compares with the reference for the configured path. see
 * docs/research/pot/algorithms.md
 *
 * @author Everson
 */
public class potCrc4ever {

    private potCrc4ever() {
    }

    /**
     * size of the per hop input
     */
    public final static int hopSize = 10;

    /**
     * compute crc-32c
     *
     * @param buf buffer
     * @param ofs offset
     * @param len length
     * @return crc value
     */
    public static int crc32c(byte[] buf, int ofs, int len) {
        CRC32C crc = new CRC32C();
        crc.update(buf, ofs, len);
        return (int) crc.getValue();
    }

    /**
     * get the per hop input
     *
     * @param prev previous proof
     * @param nodeId node polynomial
     * @param next decoded next node index
     * @return input bytes
     */
    public static byte[] hopInput(int prev, int nodeId, int next) {
        byte[] buf = new byte[hopSize];
        bits.msbPutD(buf, 0, nodeId);
        bits.msbPutW(buf, 4, next);
        bits.msbPutD(buf, 6, prev);
        return buf;
    }

    /**
     * update the proof at a transit node
     *
     * @param prev previous proof
     * @param nodeId node polynomial
     * @param next decoded next node index
     * @return new proof
     */
    public static int hop(int prev, int nodeId, int next) {
        return crc32c(hopInput(prev, nodeId, next), 0, hopSize);
    }

    /**
     * get the initial proof inserted by the headend
     *
     * @param alg algorithm, crc4ever or crc4ever-rb
     * @param profile profile id
     * @param routeId routeid, 16 bytes
     * @return initial proof
     */
    public static int seed(int alg, int profile, byte[] routeId) {
        switch (alg) {
            case potHeader.algCrc4ever:
                return 0;
            case potHeader.algCrc4everRb:
                byte[] buf = new byte[4 + routeId.length];
                bits.msbPutD(buf, 0, profile);
                bits.byteCopy(routeId, 0, buf, 4, routeId.length);
                return crc32c(buf, 0, buf.length);
            default:
                throw new IllegalArgumentException("not a crc4ever algorithm: " + alg);
        }
    }

    /**
     * compute the expected proof at the egress
     *
     * @param coeffs node polynomials, indexed by node index
     * @param seed initial proof
     * @param ids path node indexes, the last one is the egress
     * @return expected proof
     */
    public static int reference(cryHashCrcPoly[] coeffs, int seed, int[] ids) {
        int acc = seed;
        for (int i = 0; i < ids.length - 1; i++) {
            acc = hop(acc, coeffs[ids[i]].intCoeff(), ids[i + 1]);
        }
        return acc;
    }

}
