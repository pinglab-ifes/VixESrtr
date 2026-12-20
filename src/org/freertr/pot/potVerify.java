package org.freertr.pot;

import java.util.Arrays;
import org.freertr.cfg.cfgAll;
import org.freertr.cfg.cfgIfc;
import org.freertr.cfg.cfgPotProf;
import org.freertr.ifc.ifcPolkaPot;
import org.freertr.pack.packHolder;
import org.freertr.util.bits;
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
        if (prf.policy == potCapability.polOff) {
            prf.cntDisabled++;
            ifc.cntr.drop(pck, counter.reasons.notUp);
            return false;
        }
        boolean deliver = prf.policy == potCapability.polMonitor;
        if (pck.POTalg != prf.algorithm) {
            prf.cntMalformed++;
            return fail(pck, ifc, deliver);
        }
        if (pck.POTepoch != prf.epoch) {
            prf.cntEpoch++;
            return fail(pck, ifc, deliver);
        }
        if (!prf.refresh()) {
            prf.cntUnresolved++;
            return fail(pck, ifc, deliver);
        }
        if (!Arrays.equals(pck.NSHmdv, prf.expRouteId)) {
            prf.cntRoute++;
            return fail(pck, ifc, deliver);
        }
        if (bits.msbGetD(pck.POTbody, 0) != prf.expProof) {
            prf.cntFail++;
            return fail(pck, ifc, deliver);
        }
        prf.cntPass++;
        return true;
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
     * active profile, the proof of transit header was stripped
     *
     * @param pck packet, polka header parsed
     * @return true if dropped, false to deliver
     */
    public static boolean missing(packHolder pck) {
        for (int i = 0; i < cfgAll.potProfs.size(); i++) {
            cfgPotProf prf = cfgAll.potProfs.get(i);
            if (prf == null) {
                continue;
            }
            if (prf.policy == potCapability.polOff) {
                continue;
            }
            if (!prf.refresh()) {
                continue;
            }
            if (!Arrays.equals(pck.NSHmdv, prf.expRouteId)) {
                continue;
            }
            prf.cntMissing++;
            return prf.policy == potCapability.polEnforce;
        }
        return false;
    }

}
