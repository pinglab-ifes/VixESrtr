package org.freertr.ifc;

import org.freertr.ip.ipFwd;
import org.freertr.ip.ipMpls;
import org.freertr.pack.packHolder;
import org.freertr.pot.potCapability;
import org.freertr.pot.potCrc4ever;
import org.freertr.pot.potHeader;
import org.freertr.util.bits;
import org.freertr.util.counter;
import org.freertr.util.debugger;
import org.freertr.util.logger;
import org.freertr.util.state;

/**
 * proof of transit packet handler, EtherType 0x88B5 (ADR-0001)
 *
 * transit nodes update the proof and forward like polka; the node whose
 * decode yields 0 verifies before delivering
 *
 * @author Everson
 */
public class ifcPolkaPot implements ifcUp {

    /**
     * counter of this interface
     */
    public counter cntr = new counter();

    /**
     * server that sends our packets
     */
    public ifcDn lower = new ifcNull();

    /**
     * polka handler of the interface: node id and decoder
     */
    public final ifcPolka polka;

    /**
     * algorithms accepted
     */
    public final int[] algs;

    /**
     * ipv4 forwarder
     */
    public ipFwd fwd4;

    /**
     * ipv6 forwarder
     */
    public ipFwd fwd6;

    /**
     * ethtyp forwarder
     */
    public final ifcEthTyp fwdE;

    /**
     * mpls forwarder
     */
    public ipMpls fwdM;

    /**
     * malformed headers
     */
    public long cntMalformed;

    /**
     * algorithm not accepted here
     */
    public long cntUnsupported;

    /**
     * no such profile at the egress
     */
    public long cntUnknown;

    /**
     * ttl expired
     */
    public long cntTtl;

    /**
     * forwarded in transit
     */
    public long cntTransit;

    /**
     * create instance
     *
     * @param e ethtyp
     * @param p polka handler
     * @param a algorithms accepted
     */
    public ifcPolkaPot(ifcEthTyp e, ifcPolka p, int[] a) {
        fwdE = e;
        polka = p;
        algs = a;
    }

    /**
     * check if an algorithm is accepted
     *
     * @param alg algorithm id
     * @return true if accepted
     */
    public boolean accepts(int alg) {
        for (int i = 0; i < algs.length; i++) {
            if (algs[i] == alg) {
                return true;
            }
        }
        return false;
    }

    /**
     * get the accepted algorithms as configuration text
     *
     * @return names separated by spaces
     */
    public String getAlgs() {
        String s = "";
        for (int i = 0; i < algs.length; i++) {
            s += " " + potCapability.algName(algs[i]);
        }
        return s.trim();
    }

    /**
     * update the proof at a transit node
     *
     * @param pck packet
     * @param next decoded next node index
     * @return false on success, true if the packet was dropped
     */
    public boolean update(packHolder pck, int next) {
        switch (pck.POTalg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                int prev = bits.msbGetD(pck.POTbody, 0);
                int node = polka.coeffs[polka.localId].intCoeff();
                bits.msbPutD(pck.POTbody, 0, potCrc4ever.hop(prev, node, next));
                return false;
            default:
                cntUnsupported++;
                cntr.drop(pck, counter.reasons.badProto);
                return true;
        }
    }

    public void setParent(ifcDn parent) {
        lower = parent;
    }

    public counter getCounter() {
        return cntr;
    }

    public void closeUp() {
    }

    public void setState(state.states stat) {
    }

    public String toString() {
        return "polkapot on " + lower;
    }

    public void recvPack(packHolder pck) {
        cntr.rx(pck);
        if (pck.msbGetW(0) != potHeader.type) {
            return;
        }
        pck.getSkip(2);
        int res = potHeader.parseHeader(pck);
        if (res == potHeader.resUnsupported) {
            cntUnsupported++;
            cntr.drop(pck, counter.reasons.badProto);
            return;
        }
        if (res != potHeader.resOk) {
            cntMalformed++;
            cntr.drop(pck, counter.reasons.badHdr);
            return;
        }
        if (!accepts(pck.POTalg)) {
            cntUnsupported++;
            cntr.drop(pck, counter.reasons.badProto);
            return;
        }
        if (debugger.ifcPolkaEvnt) {
            logger.debug("pot rx ttl=" + pck.NSHttl + " alg=" + pck.POTalg + " profile=" + Integer.toUnsignedString(pck.POTprof) + " route=" + bits.byteDump(pck.NSHmdv, 0, -1));
        }
        ipMpls.gotPolkaPotPack(this, fwd4, fwd6, fwdE, fwdM, pck);
    }

    /**
     * clear the counters
     */
    public void clearCounters() {
        cntTransit = 0;
        cntTtl = 0;
        cntMalformed = 0;
        cntUnsupported = 0;
        cntUnknown = 0;
    }

    /**
     * get the counters as one show row
     *
     * @return transit, ttl, malformed, unsupported, unknown profile
     */
    public String getShow() {
        return cntTransit + "|" + cntTtl + "|" + cntMalformed + "|" + cntUnsupported + "|" + cntUnknown;
    }

}
