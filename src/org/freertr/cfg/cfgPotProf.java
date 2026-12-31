package org.freertr.cfg;

import java.util.ArrayList;
import java.util.List;
import org.freertr.addr.addrIP;
import org.freertr.cry.cryHashCrcPoly;
import org.freertr.ifc.ifcPolka;
import org.freertr.ip.ipFwd;
import org.freertr.ip.ipFwdTab;
import org.freertr.pot.potAlgorithm;
import org.freertr.pot.potCapability;
import org.freertr.pot.potHeader;
import org.freertr.pot.potVerify;
import org.freertr.tab.tabRouteEntry;
import org.freertr.user.userFilter;
import org.freertr.user.userHelp;
import org.freertr.util.bits;
import org.freertr.util.cmds;

/**
 * proof of transit profile (ADR-0005)
 *
 * one named object holds what the headend, the transit nodes and the egress
 * verifier must agree on: profile id, algorithm, path, policy and epoch
 *
 * @author Everson
 */
public class cfgPotProf implements Comparable<cfgPotProf>, cfgGeneric {

    /**
     * name of profile
     */
    public String name;

    /**
     * description
     */
    public String description;

    /**
     * profile id carried in the packet, 0 if not set
     */
    public int id;

    /**
     * algorithm id
     */
    public int algorithm = potHeader.algCrc4ever;

    /**
     * vrf to resolve the path in
     */
    public cfgVrf vrf;

    /**
     * hops of the path, the last one is the egress
     */
    public List<addrIP> path = new ArrayList<addrIP>();

    /**
     * policy
     */
    public int policy = potCapability.polEnforce;

    /**
     * epoch
     */
    public int epoch;

    /**
     * verified packets that passed
     */
    public long cntPass;

    /**
     * proof did not match
     */
    public long cntFail;

    /**
     * routeid differs from the profile path
     */
    public long cntRoute;

    /**
     * epoch differs
     */
    public long cntEpoch;

    /**
     * algorithm differs from the profile
     */
    public long cntMalformed;

    /**
     * path could not be resolved
     */
    public long cntUnresolved;

    /**
     * profile policy is off
     */
    public long cntDisabled;

    /**
     * plain polka packet for this profile's route
     */
    public long cntMissing;

    /**
     * expected routeid, valid after a successful refresh
     */
    public byte[] expRouteId;

    /**
     * verifier material the egress checks the body against, valid after a
     * successful refresh
     */
    public byte[] expBody;

    /**
     * node indexes of the resolved path, valid after a refresh that resolved
     */
    public int[] expIds;

    /**
     * the resolved path shares its routeid with another path: the profile
     * never verifies, but still protects its routeid (fails closed)
     */
    public boolean expConflict;

    /**
     * reason the expected values are not valid, null if they are
     */
    public String expError = "not computed";

    private long expTime;

    /**
     * defaults text
     */
    public final static userFilter[] defaultF = {
        new userFilter("pot-profile .*", cmds.tabulator + cmds.negated + cmds.tabulator + "description", null),
        new userFilter("pot-profile .*", cmds.tabulator + "algorithm crc4ever-crc32c", null),
        new userFilter("pot-profile .*", cmds.tabulator + "policy enforce", null),
        new userFilter("pot-profile .*", cmds.tabulator + "epoch 0", null)
    };

    /**
     * create new profile
     *
     * @param nam name of profile
     */
    public cfgPotProf(String nam) {
        name = nam;
    }

    public int compareTo(cfgPotProf o) {
        return name.toLowerCase().compareTo(o.name.toLowerCase());
    }

    public String toString() {
        return "pot profile " + name;
    }

    public void getHelp(userHelp l) {
        l.add(null, false, 1, new int[]{2, -1}, "description", "specify description");
        l.add(null, false, 2, new int[]{2, -1}, "<str>", "text");
        l.add(null, false, 1, new int[]{2}, "id", "profile id carried in the packet");
        l.add(null, false, 2, new int[]{-1}, "<num>", "id, 1 to 4294967295");
        l.add(null, false, 1, new int[]{2}, "algorithm", "proof of transit algorithm");
        l.add(null, false, 2, new int[]{-1}, "<str>", "algorithm: crc4ever-crc32c, crc4ever-crc32c-rb");
        l.add(null, false, 1, new int[]{2}, "vrf", "vrf to resolve the path in");
        l.add(null, false, 2, new int[]{-1}, "<name:vrf>", "vrf name");
        l.add(null, false, 1, new int[]{2}, "path", "hops of the path, the last one is the egress");
        l.add(null, false, 2, new int[]{2, -1}, "<addr>", "hop address");
        l.add(null, false, 1, new int[]{2}, "policy", "verification policy");
        l.add(null, false, 2, new int[]{-1}, "off", "no proof of transit");
        l.add(null, false, 2, new int[]{-1}, "monitor", "verify and count, forward anyway");
        l.add(null, false, 2, new int[]{-1}, "enforce", "drop on any failure");
        l.add(null, false, 1, new int[]{2}, "epoch", "parameter generation");
        l.add(null, false, 2, new int[]{-1}, "<num>", "epoch, 0 to 255");
    }

    public String getPrompt() {
        return "potprof";
    }

    private String getPathText() {
        String s = "";
        for (int i = 0; i < path.size(); i++) {
            s += " " + path.get(i);
        }
        return s.trim();
    }

    public List<String> getShRun(int filter) {
        List<String> l = new ArrayList<String>();
        l.add("pot-profile " + name);
        cmds.cfgLine(l, description == null, cmds.tabulator, "description", "" + description);
        cmds.cfgLine(l, id == 0, cmds.tabulator, "id", Integer.toUnsignedString(id));
        l.add(cmds.tabulator + "algorithm " + potCapability.algName(algorithm));
        if (vrf == null) {
            l.add(cmds.tabulator + "no vrf");
        } else {
            l.add(cmds.tabulator + "vrf " + vrf.name);
        }
        cmds.cfgLine(l, path.size() < 1, cmds.tabulator, "path", getPathText());
        l.add(cmds.tabulator + "policy " + potCapability.policy2string(policy));
        l.add(cmds.tabulator + "epoch " + epoch);
        l.add(cmds.tabulator + cmds.finish);
        l.add(cmds.comment);
        if ((filter & 1) == 0) {
            return l;
        }
        return userFilter.filterText(l, defaultF);
    }

    public void doCfgStr(cmds cmd) {
        String s = cmd.word();
        if (s.equals("description")) {
            description = cmd.getRemaining();
            return;
        }
        if (s.equals("id")) {
            long i = bits.str2long(cmd.word());
            if ((i < 1) || (i > 0xffffffffL)) {
                cmd.error("id must be 1 to 4294967295");
                return;
            }
            id = (int) i;
            return;
        }
        if (s.equals("algorithm")) {
            s = cmd.word();
            int alg = potCapability.algByName(s);
            if (alg < 0) {
                cmd.error("unknown algorithm " + s);
                return;
            }
            if (!potAlgorithm.isImplemented(alg)) {
                cmd.error("algorithm " + s + " not implemented yet");
                return;
            }
            algorithm = alg;
            return;
        }
        if (s.equals("vrf")) {
            cfgVrf v = cfgAll.vrfFind(cmd.word(), false);
            if (v == null) {
                cmd.error("no such vrf");
                return;
            }
            vrf = v;
            return;
        }
        if (s.equals("path")) {
            List<addrIP> lst = new ArrayList<addrIP>();
            for (;;) {
                s = cmd.word();
                if (s.length() < 1) {
                    break;
                }
                addrIP a = new addrIP();
                if (a.fromString(s)) {
                    cmd.error("bad address " + s);
                    return;
                }
                lst.add(a);
            }
            if (lst.size() < 1) {
                cmd.error("no hops given");
                return;
            }
            path = lst;
            return;
        }
        if (s.equals("policy")) {
            int pol = potCapability.string2policy(cmd.word());
            if (pol < 0) {
                cmd.error("policy must be off, monitor or enforce");
                return;
            }
            policy = pol;
            ipFwdTab.potSteerTrigger();
            return;
        }
        if (s.equals("epoch")) {
            s = cmd.word();
            int i = bits.str2num(s);
            if ((i < 0) || (i > 255) || !s.equals("" + i)) {
                cmd.error("epoch must be 0 to 255");
                return;
            }
            epoch = i;
            return;
        }
        if (!s.equals(cmds.negated)) {
            cmd.badCmd();
            return;
        }
        s = cmd.word();
        if (s.equals("description")) {
            description = null;
            return;
        }
        if (s.equals("id")) {
            id = 0;
            return;
        }
        if (s.equals("algorithm")) {
            algorithm = potHeader.algCrc4ever;
            return;
        }
        if (s.equals("vrf")) {
            vrf = null;
            return;
        }
        if (s.equals("path")) {
            path = new ArrayList<addrIP>();
            return;
        }
        if (s.equals("policy")) {
            policy = potCapability.polEnforce;
            ipFwdTab.potSteerTrigger();
            return;
        }
        if (s.equals("epoch")) {
            epoch = 0;
            return;
        }
        cmd.badCmd();
    }

    /**
     * find a polka interface of the vrf: node polynomials and local index
     *
     * @return interface, null if none
     */
    public cfgIfc findPolkaIfc() {
        if (vrf == null) {
            return null;
        }
        for (int i = 0; i < cfgAll.ifaces.size(); i++) {
            cfgIfc ifc = cfgAll.ifaces.get(i);
            if (ifc == null) {
                continue;
            }
            if ((ifc.polkaPack == null) || (ifc.vrfFor != vrf)) {
                continue;
            }
            return ifc;
        }
        return null;
    }

    /**
     * find the node polynomials, from a polka interface of the vrf
     *
     * @return polynomials, null if none
     */
    public cryHashCrcPoly[] findCoeffs() {
        cfgIfc ifc = findPolkaIfc();
        if (ifc == null) {
            return null;
        }
        return ifc.polkaPack.coeffs;
    }

    /**
     * check if an address belongs to this node in the vrf
     *
     * @param adr address
     * @return true if an interface of the vrf has it
     */
    public boolean isLocalAddr(addrIP adr) {
        addrIP a = new addrIP();
        for (int i = 0; i < cfgAll.ifaces.size(); i++) {
            cfgIfc ifc = cfgAll.ifaces.get(i);
            if (ifc == null) {
                continue;
            }
            if (ifc.vrfFor != vrf) {
                continue;
            }
            if (ifc.addr4 != null) {
                a.fromIPv4addr(ifc.addr4);
                if (a.compareTo(adr) == 0) {
                    return true;
                }
            }
            if (ifc.addr6 != null) {
                a.fromIPv6addr(ifc.addr6);
                if (a.compareTo(adr) == 0) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * resolve the path to node indexes, as clntPolka does; an address of this
     * node, normally the last hop at the egress, has no segment routing index
     * of its own, so it maps to the local polka node index
     *
     * @param ids where to put the indexes
     * @return null on success, the reason otherwise
     */
    public String resolve(List<Integer> ids) {
        if (vrf == null) {
            return "no vrf";
        }
        if (path.size() < 1) {
            return "no path";
        }
        for (int i = 0; i < path.size(); i++) {
            addrIP adr = path.get(i);
            if (isLocalAddr(adr)) {
                cfgIfc ifc = findPolkaIfc();
                if (ifc == null) {
                    return "no polka interface in vrf";
                }
                ids.add(ifc.polkaPack.localId);
                continue;
            }
            ipFwd fwd = adr.isIPv4() ? vrf.fwd4 : vrf.fwd6;
            tabRouteEntry<addrIP> ntry = fwd.actualU.route(adr);
            if (ntry == null) {
                return "no route for " + adr;
            }
            if (ntry.best.segrouIdx < 1) {
                return "no index for " + adr;
            }
            ids.add(ntry.best.segrouIdx);
        }
        return null;
    }

    /**
     * compute the expected routeid and proof
     *
     * @param ids where to put the resolved indexes
     * @param rid where to put the routeid, at index 0
     * @param ref where to put the expected proof, at index 0
     * @return null on success, the reason otherwise
     */
    private String compute(List<Integer> ids, byte[][] rid, byte[][] ref) {
        String err = resolve(ids);
        if (err != null) {
            return err;
        }
        cryHashCrcPoly[] coeffs = findCoeffs();
        if (coeffs == null) {
            return "no polka interface in vrf";
        }
        int[] idl = new int[ids.size()];
        for (int i = 0; i < idl.length; i++) {
            idl[i] = ids.get(i);
            if (idl[i] >= coeffs.length) {
                return "index " + idl[i] + " has no polynomial";
            }
        }
        try {
            rid[0] = ifcPolka.encodeRouteIdUni(coeffs, idl);
        } catch (Exception e) {
            return "routeid does not fit 128 bits";
        }
        if (id == 0) {
            return "no id";
        }
        ref[0] = potAlgorithm.egressExpected(algorithm, coeffs, id, rid[0], idl);
        if (ref[0] == null) {
            return "algorithm not implemented";
        }
        return null;
    }

    /**
     * refresh the expected values, at most once per second
     *
     * @return true if valid
     */
    public synchronized boolean refresh() {
        long tim = bits.getTime();
        if ((tim - expTime) < 1000) {
            return expError == null;
        }
        expTime = tim;
        byte[][] rid = new byte[1][];
        byte[][] ref = new byte[1][];
        List<Integer> lst = new ArrayList<Integer>();
        String err = compute(lst, rid, ref);
        int[] ids = toArray(lst);
        boolean cnf = (err == null) && conflicting(rid[0], ids);
        if (cnf) {
            err = "routeid-conflict";
        }
        expConflict = cnf;
        expRouteId = rid[0];
        expBody = ref[0];
        expIds = ids;
        expError = err;
        return expError == null;
    }

    private static int[] toArray(List<Integer> lst) {
        int[] res = new int[lst.size()];
        for (int i = 0; i < res.length; i++) {
            res[i] = lst.get(i);
        }
        return res;
    }

    /**
     * check if another profile of the vrf resolves a different path to the
     * same routeid; such a routeid cannot tell the paths apart, so neither
     * profile may protect it (ADR-0006 section 9)
     *
     * @param rid routeid of this profile
     * @param ids path of this profile
     * @return true on conflict
     */
    private boolean conflicting(byte[] rid, int[] ids) {
        if (rid == null) {
            return false;
        }
        for (int i = 0; i < cfgAll.potProfs.size(); i++) {
            cfgPotProf oth = cfgAll.potProfs.get(i);
            if ((oth == null) || (oth == this) || (oth.vrf != vrf)) {
                continue;
            }
            if (potVerify.routeConflict(rid, ids, oth.expRouteId, oth.expIds)) {
                return true;
            }
        }
        return false;
    }

    /**
     * clear the counters
     */
    public void clearCounters() {
        cntPass = 0;
        cntFail = 0;
        cntRoute = 0;
        cntEpoch = 0;
        cntMalformed = 0;
        cntUnresolved = 0;
        cntDisabled = 0;
        cntMissing = 0;
    }

    /**
     * get the counters as one show row
     *
     * @return name, pass, fail, route mismatch, stale epoch, algorithm
     * mismatch, unresolved, disabled, missing
     */
    public String getShowCounters() {
        return name + "|" + cntPass + "|" + cntFail + "|" + cntRoute + "|" + cntEpoch + "|" + cntMalformed + "|"
                + cntUnresolved + "|" + cntDisabled + "|" + cntMissing;
    }

    /**
     * get the show line
     *
     * @return name, id, algorithm, policy, epoch, vrf, path, indexes, routeid,
     * reference
     */
    public String getShow() {
        String beg = name + "|" + Integer.toUnsignedString(id) + "|" + potCapability.algName(algorithm) + "|"
                + potCapability.policy2string(policy) + "|" + epoch + "|" + (vrf == null ? "-" : vrf.name) + "|"
                + (path.size() < 1 ? "-" : getPathText()) + "|";
        List<Integer> lst = new ArrayList<Integer>();
        byte[][] rid = new byte[1][];
        byte[][] ref = new byte[1][];
        String err = compute(lst, rid, ref);
        if ((err == null) && conflicting(rid[0], toArray(lst))) {
            err = "routeid-conflict";
        }
        String idt = "";
        for (int i = 0; i < lst.size(); i++) {
            idt += " " + lst.get(i);
        }
        beg += (idt.length() < 1 ? "-" : idt.trim()) + "|" + (rid[0] == null ? "-" : bits.toHex(rid[0])) + "|";
        if (err != null) {
            return beg + err;
        }
        return beg + bits.toHex(ref[0]);
    }

}
