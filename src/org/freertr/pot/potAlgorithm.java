package org.freertr.pot;

import java.util.Arrays;
import org.freertr.cry.cryHashCrcPoly;
import org.freertr.util.bits;

/**
 * proof of transit algorithms: the one place that knows what each algorithm
 * does at the headend, at a transit node and at the egress
 *
 * the java dataplane, the profile computation and the golden vector generator
 * all go through here, so the vectors describe exactly what java does; an
 * algorithm that is not implemented returns an error everywhere, and the
 * callers drop the packet (fail closed)
 *
 * @author Everson
 */
public class potAlgorithm {

    private potAlgorithm() {
    }

    /**
     * check if an algorithm is implemented in the java dataplane
     *
     * @param alg algorithm id
     * @return true if implemented
     */
    public static boolean isImplemented(int alg) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                return true;
            default:
                return false;
        }
    }

    /**
     * body of a new packet at the headend
     *
     * @param alg algorithm id
     * @param profile profile id
     * @param routeId routeid of the packet
     * @return body, null if the algorithm is not implemented
     */
    public static byte[] headendBody(int alg, int profile, byte[] routeId) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                byte[] body = new byte[potHeader.bodySize(alg)];
                bits.msbPutD(body, 0, potCrc4ever.seed(alg, profile, routeId));
                return body;
            default:
                return null;
        }
    }

    /**
     * update the body at a transit node
     *
     * @param alg algorithm id
     * @param body body to update in place
     * @param nodeId node identifier, the polka polynomial of the node
     * @param next decoded next node index
     * @return false on success, true if the algorithm is not implemented
     */
    public static boolean transitUpdate(int alg, byte[] body, int nodeId, int next) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                bits.msbPutD(body, 0, potCrc4ever.hop(bits.msbGetD(body, 0), nodeId, next));
                return false;
            default:
                return true;
        }
    }

    /**
     * the value the egress checks the body against, for one path
     *
     * @param alg algorithm id
     * @param coeffs polka polynomials of the domain
     * @param profile profile id
     * @param routeId routeid of the path
     * @param ids node indexes of the path, egress last
     * @return verifier material, null if the algorithm is not implemented
     */
    public static byte[] egressExpected(int alg, cryHashCrcPoly[] coeffs, int profile, byte[] routeId, int[] ids) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                byte[] exp = new byte[potHeader.bodySize(alg)];
                bits.msbPutD(exp, 0, potCrc4ever.reference(coeffs, potCrc4ever.seed(alg, profile, routeId), ids));
                return exp;
            default:
                return null;
        }
    }

    /**
     * check the body at the egress
     *
     * @param alg algorithm id
     * @param body body of the packet
     * @param expected verifier material from egressExpected
     * @return true if the proof is valid, false otherwise or if the algorithm
     * is not implemented
     */
    public static boolean egressCheck(int alg, byte[] body, byte[] expected) {
        if ((body == null) || (expected == null)) {
            return false;
        }
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                return Arrays.equals(body, expected);
            default:
                return false;
        }
    }

}
