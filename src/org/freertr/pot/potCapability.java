package org.freertr.pot;

import java.util.Set;
import java.util.TreeSet;

/**
 * proof of transit dataplane capabilities and the export rule
 *
 * a dataplane announces its features in the "capabilities" hello line. pot
 * is offloaded only when the dataplane announced the framework and the
 * profile's own token; otherwise the route is not offloaded (monitor) or
 * exported as a drop route (enforce). a pot tunnel is never exported as a
 * plain polka route. see docs/research/pot/control-plane.md
 *
 * @author Everson
 */
public class potCapability {

    private potCapability() {
    }

    /**
     * framework token
     */
    public final static String tokFramework = "pot";

    /**
     * the dataplane can drop on failure
     */
    public final static String tokEnforce = "pot-enforce";

    /**
     * the dataplane can act as egress verifier
     */
    public final static String tokVerify = "pot-verify";

    /**
     * the dataplane keeps replay windows
     */
    public final static String tokReplay = "pot-replay";

    /**
     * pot disabled
     */
    public final static int polOff = 0;

    /**
     * verify and count, forward anyway
     */
    public final static int polMonitor = 1;

    /**
     * drop on any failure
     */
    public final static int polEnforce = 2;

    /**
     * not a pot route, export as plain polka as today
     */
    public final static int decPlain = 0;

    /**
     * export as a pot route
     */
    public final static int decExport = 1;

    /**
     * do not offload, the controller handles the traffic in software
     */
    public final static int decSoftware = 2;

    /**
     * export a drop route
     */
    public final static int decDrop = 3;

    /**
     * get the capability token of an algorithm
     *
     * @param alg algorithm id
     * @return token, null if unknown
     */
    public static String algToken(int alg) {
        switch (alg) {
            case potHeader.algCrc4ever:
                return "pot-crc4ever-crc32c";
            case potHeader.algCrc4everRb:
                return "pot-crc4ever-crc32c-rb";
            case potHeader.algShamirM31:
                return "pot-shamir-m31";
            case potHeader.algPathsecHsip:
                return "pot-pathsec-hsip24-t32";
            case potHeader.algPathsecSip:
                return "pot-pathsec-sip24-t64";
            case potHeader.algPathsecHmac:
                return "pot-pathsec-hmac256-t64";
            case potHeader.algPathsecCrc:
                return "pot-pathsec-crc32-repro";
            default:
                return null;
        }
    }

    /**
     * get the configuration name of an algorithm
     *
     * @param alg algorithm id
     * @return name, null if unknown
     */
    public static String algName(int alg) {
        String tok = algToken(alg);
        if (tok == null) {
            return null;
        }
        return tok.substring(tokFramework.length() + 1);
    }

    /**
     * get an algorithm by its configuration name
     *
     * @param name name
     * @return algorithm id, -1 if unknown
     */
    public static int algByName(String name) {
        for (int alg = 0; alg < 256; alg++) {
            String nam = algName(alg);
            if ((nam != null) && nam.equals(name)) {
                return alg;
            }
        }
        return -1;
    }

    /**
     * get policy name
     *
     * @param pol policy
     * @return name
     */
    public static String policy2string(int pol) {
        switch (pol) {
            case polOff:
                return "off";
            case polMonitor:
                return "monitor";
            case polEnforce:
                return "enforce";
            default:
                return "unknown=" + pol;
        }
    }

    /**
     * get policy by name
     *
     * @param name name
     * @return policy, -1 if unknown
     */
    public static int string2policy(String name) {
        for (int pol = polOff; pol <= polEnforce; pol++) {
            if (policy2string(pol).equals(name)) {
                return pol;
            }
        }
        return -1;
    }

    /**
     * split a capabilities line into tokens
     *
     * @param line text after "capabilities", null if none was received
     * @return tokens, sorted
     */
    public static TreeSet<String> parseTokens(String line) {
        TreeSet<String> res = new TreeSet<String>();
        if (line == null) {
            return res;
        }
        String[] lst = line.trim().split("\\s+");
        for (int i = 0; i < lst.length; i++) {
            if (lst[i].length() < 1) {
                continue;
            }
            res.add(lst[i]);
        }
        return res;
    }

    /**
     * get the pot related tokens
     *
     * @param caps tokens
     * @return pot tokens separated by spaces, empty if none
     */
    public static String potTokens(Set<String> caps) {
        String res = "";
        for (String s : caps) {
            if (!s.equals(tokFramework) && !s.startsWith(tokFramework + "-")) {
                continue;
            }
            res += " " + s;
        }
        return res.trim();
    }

    /**
     * decide how to export a route
     *
     * @param caps tokens of the dataplane
     * @param alg algorithm id of the profile
     * @param policy profile policy
     * @param verifier true if this dataplane verifies (egress)
     * @return decision
     */
    public static int exportDecision(Set<String> caps, int alg, int policy, boolean verifier) {
        if (policy == polOff) {
            return decPlain;
        }
        int fallback = decSoftware;
        if (policy == polEnforce) {
            fallback = decDrop;
        }
        String tok = algToken(alg);
        if (tok == null) {
            return fallback;
        }
        if (!caps.contains(tokFramework) || !caps.contains(tok)) {
            return fallback;
        }
        if (verifier && !caps.contains(tokVerify)) {
            return fallback;
        }
        if ((policy == polEnforce) && !caps.contains(tokEnforce)) {
            return decDrop;
        }
        return decExport;
    }

    /**
     * get decision name
     *
     * @param dec decision
     * @return name
     */
    public static String decision2string(int dec) {
        switch (dec) {
            case decPlain:
                return "plain-polka";
            case decExport:
                return "export";
            case decSoftware:
                return "software";
            case decDrop:
                return "drop";
            default:
                return "unknown=" + dec;
        }
    }

}
