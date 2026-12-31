package org.freertr.ifc;

import org.freertr.ip.ipFwd;
import org.freertr.ip.ipMpls;
import org.freertr.pack.packHolder;
import org.freertr.pot.potAlgorithm;
import org.freertr.pot.potCapability;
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
        int node = polka.coeffs[polka.localId].intCoeff();
        if (!potAlgorithm.transitUpdate(pck.POTalg, pck.POTbody, node, next)) {
            return false;
        }
        cntUnsupported++;
        cntr.drop(pck, counter.reasons.badProto);
        return true;
    }

    /**
     * parse the headers of a received packet and check the algorithm
     *
     * @param pck packet, starting after the ethertype
     * @return potHeader.resOk to go on, the parse result otherwise; the
     * packet was dropped and counted
     */
    public int parse(packHolder pck) {
        int res = potHeader.parseHeader(pck);
        if (res == potHeader.resUnsupported) {
            cntUnsupported++;
            cntr.drop(pck, counter.reasons.badProto);
            return res;
        }
        if (res != potHeader.resOk) {
            cntMalformed++;
            cntr.drop(pck, counter.reasons.badHdr);
            return res;
        }
        if (!accepts(pck.POTalg)) {
            cntUnsupported++;
            cntr.drop(pck, counter.reasons.badProto);
            return potHeader.resUnsupported;
        }
        return potHeader.resOk;
    }

    /**
     * one polka step of a parsed packet: decode, ttl, and the transit update
     *
     * @param pck packet, headers parsed
     * @return next node index, 0 if the packet ends here, -1 if it was
     * dropped and counted
     */
    public int step(packHolder pck) {
        int id = polka.decodeRouteId(pck);
        if (debugger.ifcPolkaEvnt) {
            logger.debug("pot fwd to=" + id + " at=" + polka.localId + " profile=" + Integer.toUnsignedString(pck.POTprof) + " route=" + bits.byteDump(pck.NSHmdv, 0, -1));
        }
        pck.NSHttl--;
        if (pck.NSHttl < 1) {
            cntTtl++;
            return -1;
        }
        if (id == 0) {
            return 0;
        }
        if (update(pck, id)) {
            return -1;
        }
        return id;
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
        if (parse(pck) != potHeader.resOk) {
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
