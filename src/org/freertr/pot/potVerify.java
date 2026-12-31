package org.freertr.pot;

import java.util.Arrays;
import org.freertr.cfg.cfgAll;
import org.freertr.cfg.cfgIfc;
import org.freertr.cfg.cfgPotProf;
import org.freertr.ifc.ifcPolkaPot;
import org.freertr.pack.packHolder;
import org.freertr.util.counter;

/**
 * proof of transit egress verification
 *
 * the egress finds the profile by its id, checks algorithm, epoch, routeid
 * and proof, and applies the profile policy: monitor counts and delivers,
 * enforce drops on any failure. a packet for an unknown profile is always
 * dropped. see docs/research/pot/security-model.md
 *
 * @author Everson
 */
public class potVerify {

    private potVerify() {
    }

    /**
     * find a profile by its id
     *
     * @param id profile id
     * @return profile, null if none
     */
    public static cfgPotProf findProfile(int id) {
        if (id == 0) {
            return null;
        }
        for (int i = 0; i < cfgAll.potProfs.size(); i++) {
            cfgPotProf prf = cfgAll.potProfs.get(i);
            if (prf == null) {
                continue;
            }
            if (prf.id == id) {
                return prf;
            }
        }
        return null;
    }

    /**
     * verify a packet that ends here
     *
     * @param pck packet, headers parsed
     * @param ifc receiving handler, for its counters
     * @return true to deliver, false if dropped
     */
    public static boolean verify(packHolder pck, ifcPolkaPot ifc) {
        cfgPotProf prf = findProfile(pck.POTprof);
        if (prf == null) {
            ifc.cntUnknown++;
            ifc.cntr.drop(pck, counter.reasons.notInTab);
            return false;
        }
        int res = checkProfile(pck, prf.algorithm, prf.epoch, prf.policy);
        if (res == vrdPass) {
            if (prf.refresh()) {
                res = checkPath(pck, prf.algorithm, prf.expRouteId, prf.expBody);
            } else {
                res = vrdUnresolved;
            }
        }
        switch (res) {
            case vrdPass:
                prf.cntPass++;
                return true;
            case vrdDisabled:
                prf.cntDisabled++;
                ifc.cntr.drop(pck, counter.reasons.notUp);
                return false;
            case vrdAlg:
                prf.cntMalformed++;
                break;
            case vrdEpoch:
                prf.cntEpoch++;
                break;
            case vrdUnresolved:
                prf.cntUnresolved++;
                break;
            case vrdRoute:
                prf.cntRoute++;
                break;
            default:
                prf.cntFail++;
                break;
        }
        return fail(pck, ifc, prf.policy == potCapability.polMonitor);
    }

    private static boolean fail(packHolder pck, ifcPolkaPot ifc, boolean deliver) {
        if (deliver) {
            return true;
        }
        ifc.cntr.drop(pck, counter.reasons.badSum);
        return false;
    }

    /**
     * clear the counters of every profile and every proof of transit interface
     */
    public static void clearCounters() {
        for (int i = 0; i < cfgAll.potProfs.size(); i++) {
            cfgPotProf prf = cfgAll.potProfs.get(i);
            if (prf == null) {
                continue;
            }
            prf.clearCounters();
        }
        for (int i = 0; i < cfgAll.ifaces.size(); i++) {
            cfgIfc ifc = cfgAll.ifaces.get(i);
            if (ifc == null) {
                continue;
            }
            ifcPolkaPot pot = ifc.polkaPotPack;
            if (pot == null) {
                continue;
            }
            pot.clearCounters();
        }
    }

    /**
     * check a plain polka packet that ends here: if its routeid belongs to an
     * active profile, the proof of transit header was stripped; every
     * matching profile counts it, and the strictest policy decides, whatever
     * the order of the profiles; a profile in routeid-conflict never
     * verifies but still protects its routeid (ADR-0006 section 9)
     *
     * @param pck packet, polka header parsed
     * @return true if dropped, false to deliver
     */
    public static boolean missing(packHolder pck) {
        boolean drop = false;
        for (int i = 0; i < cfgAll.potProfs.size(); i++) {
            cfgPotProf prf = cfgAll.potProfs.get(i);
            if (prf == null) {
                continue;
            }
            if (prf.policy == potCapability.polOff) {
                continue;
            }
            if (!prf.refresh() && !prf.expConflict) {
                continue;
            }
            if (!isProtected(pck, prf.policy, prf.expRouteId)) {
                continue;
            }
            prf.cntMissing++;
            drop |= prf.policy == potCapability.polEnforce;
        }
        return drop;
    }

    /**
     * check if two resolved paths share a routeid without being the same
     * path
     *
     * @param ridA routeid of the first path
     * @param idsA node indexes of the first path
     * @param ridB routeid of the second path, null if unresolved
     * @param idsB node indexes of the second path, null if unresolved
     * @return true if the routeid cannot tell the two paths apart
     */
    public static boolean routeConflict(byte[] ridA, int[] idsA, byte[] ridB, int[] idsB) {
        if ((ridA == null) || (ridB == null) || (idsA == null) || (idsB == null)) {
            return false;
        }
        if (!Arrays.equals(ridA, ridB)) {
            return false;
        }
        return !Arrays.equals(idsA, idsB);
    }

    /**
     * the result of verifying a packet that ends here
     */
    public final static int vrdPass = 0;

    /**
     * the proof does not match the path
     */
    public final static int vrdFail = 1;

    /**
     * the routeid is not the one of the profile path
     */
    public final static int vrdRoute = 2;

    /**
     * the epoch is not the one of the profile
     */
    public final static int vrdEpoch = 3;

    /**
     * the algorithm is not the one of the profile
     */
    public final static int vrdAlg = 4;

    /**
     * the profile path does not resolve
     */
    public final static int vrdUnresolved = 5;

    /**
     * the profile policy is off
     */
    public final static int vrdDisabled = 6;

    /**
     * convert a verdict to the counter name used by show
     *
     * @param res verdict
     * @return name
     */
    public static String verdict2string(int res) {
        switch (res) {
            case vrdPass:
                return "pass";
            case vrdFail:
                return "fail";
            case vrdRoute:
                return "route-mismatch";
            case vrdEpoch:
                return "stale-epoch";
            case vrdAlg:
                return "alg-mismatch";
            case vrdUnresolved:
                return "unresolved";
            case vrdDisabled:
                return "disabled";
            default:
                return "unknown";
        }
    }

    /**
     * first stage of the egress check: the profile itself
     *
     * @param pck packet, headers parsed
     * @param alg algorithm of the profile
     * @param epoch epoch of the profile
     * @param policy policy of the profile
     * @return vrdPass, vrdDisabled, vrdAlg or vrdEpoch
     */
    public static int checkProfile(packHolder pck, int alg, int epoch, int policy) {
        if (policy == potCapability.polOff) {
            return vrdDisabled;
        }
        if (pck.POTalg != alg) {
            return vrdAlg;
        }
        if (pck.POTepoch != epoch) {
            return vrdEpoch;
        }
        return vrdPass;
    }

    /**
     * second stage of the egress check: routeid and proof against the
     * expected values of the profile path
     *
     * @param pck packet, headers parsed
     * @param alg algorithm of the profile
     * @param expRoute expected routeid, null if the path does not resolve
     * @param expBody verifier material from potAlgorithm.egressExpected
     * @return vrdPass, vrdUnresolved, vrdRoute or vrdFail
     */
    public static int checkPath(packHolder pck, int alg, byte[] expRoute, byte[] expBody) {
        if ((expRoute == null) || (expBody == null)) {
            return vrdUnresolved;
        }
        if (!Arrays.equals(pck.NSHmdv, expRoute)) {
            return vrdRoute;
        }
        if (!potAlgorithm.egressCheck(alg, pck.POTbody, expBody)) {
            return vrdFail;
        }
        return vrdPass;
    }

    /**
     * both stages of the egress check
     *
     * @param pck packet, headers parsed
     * @param alg algorithm of the profile
     * @param epoch epoch of the profile
     * @param policy policy of the profile
     * @param expRoute expected routeid, null if the path does not resolve
     * @param expBody verifier material
     * @return verdict
     */
    public static int verdict(packHolder pck, int alg, int epoch, int policy, byte[] expRoute, byte[] expBody) {
        int res = checkProfile(pck, alg, epoch, policy);
        if (res != vrdPass) {
            return res;
        }
        return checkPath(pck, alg, expRoute, expBody);
    }

    /**
     * check if a plain polka packet that ends here uses a protected route
     *
     * @param pck packet, polka header parsed
     * @param policy policy of the profile
     * @param expRoute expected routeid of the profile, null if unresolved
     * @return true if the profile protects the route of the packet
     */
    public static boolean isProtected(packHolder pck, int policy, byte[] expRoute) {
        if (policy == potCapability.polOff) {
            return false;
        }
        if (expRoute == null) {
            return false;
        }
        return Arrays.equals(pck.NSHmdv, expRoute);
    }

}
