package org.freertr.pot;

/**
 * proof of transit messages of the common message api, encoding and
 * validation (ADR-0006 sections 1, 2 and 6)
 *
 * both directions use the same strict rules: canonical decimal and lowercase
 * hex, exact lengths, nothing truncated, padded or guessed; a field that does
 * not follow them makes the whole message invalid
 *
 * @author Everson
 */
public class potMsg {

    private potMsg() {
    }

    /**
     * capability token of this message set
     */
    public final static String tokVersion = "pot-v1";

    /**
     * port table
     */
    public final static String tabPort = "potport";

    /**
     * transit material table
     */
    public final static String tabKey = "potkey";

    /**
     * egress verifier table
     */
    public final static String tabProf = "potprof";

    /**
     * headend route table, ipv4
     */
    public final static String tabRoute4 = "potroute4";

    /**
     * headend route table, ipv6
     */
    public final static String tabRoute6 = "potroute6";

    /**
     * acknowledgement message
     */
    public final static String msgState = "potstate";

    /**
     * payload length: the message carries no payload, written as -
     */
    public final static int lenNone = -1;

    /**
     * payload length: not defined for this algorithm and table, refused
     */
    public final static int lenUndefined = -2;

    /**
     * the payload length an algorithm uses in a table (ADR-0006 section 6)
     *
     * @param alg algorithm id
     * @param table table name
     * @return bytes, lenNone or lenUndefined
     */
    public static int payloadLen(int alg, String table) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                if (table.equals(tabKey)) {
                    return lenNone;
                }
                if (table.equals(tabProf) || table.equals(tabRoute4) || table.equals(tabRoute6)) {
                    return 4;
                }
                return lenUndefined;
            default:
                return lenUndefined;
        }
    }

    /**
     * the init mode an algorithm uses at the headend
     *
     * @param alg algorithm id
     * @return mode, null if not defined
     */
    public static String initMode(int alg) {
        switch (alg) {
            case potHeader.algCrc4ever:
            case potHeader.algCrc4everRb:
                return "static";
            default:
                return null;
        }
    }

    /**
     * encode an unsigned decimal
     *
     * @param v value, taken as unsigned 32 bits
     * @return text
     */
    public static String dec(int v) {
        return Integer.toUnsignedString(v);
    }

    /**
     * encode an algorithm id
     *
     * @param alg algorithm id
     * @return two lowercase hex digits
     */
    public static String alg2str(int alg) {
        return String.format("%02x", alg & 0xff);
    }

    /**
     * encode bytes as lowercase hex
     *
     * @param buf bytes, null for none
     * @return hex, or - for none
     */
    public static String hex(byte[] buf) {
        if (buf == null) {
            return "-";
        }
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < buf.length; i++) {
            s.append(String.format("%02x", buf[i] & 0xff));
        }
        return s.toString();
    }

    /**
     * parse an unsigned decimal in canonical form
     *
     * @param s text
     * @param max largest value allowed
     * @return value, -1 if not canonical or out of range
     */
    public static long parseDec(String s, long max) {
        if ((s == null) || (s.length() < 1) || (s.length() > 10)) {
            return -1;
        }
        if ((s.length() > 1) && (s.charAt(0) == '0')) {
            return -1;
        }
        long v = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c < '0') || (c > '9')) {
                return -1;
            }
            v = (v * 10) + (c - '0');
        }
        if (v > max) {
            return -1;
        }
        return v;
    }

    /**
     * parse lowercase hex of an exact length
     *
     * @param s text
     * @param len bytes expected
     * @return bytes, null if invalid
     */
    public static byte[] parseHex(String s, int len) {
        if ((s == null) || (s.length() != (len * 2))) {
            return null;
        }
        byte[] res = new byte[len];
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int d;
            if ((c >= '0') && (c <= '9')) {
                d = c - '0';
            } else if ((c >= 'a') && (c <= 'f')) {
                d = c - 'a' + 10;
            } else {
                return null;
            }
            res[i / 2] |= (byte) (d << ((i % 2) == 0 ? 4 : 0));
        }
        return res;
    }

    /**
     * parse an algorithm id
     *
     * @param s text
     * @return algorithm id, -1 if invalid
     */
    public static int parseAlg(String s) {
        byte[] b = parseHex(s, 1);
        if (b == null) {
            return -1;
        }
        return b[0] & 0xff;
    }

    /**
     * encode a payload after checking its length for the algorithm and
     * table
     *
     * @param alg algorithm id
     * @param table table
     * @param val payload, null for none
     * @return text, null if it does not match the definition
     */
    public static String payload(int alg, String table, byte[] val) {
        int len = payloadLen(alg, table);
        if (len == lenUndefined) {
            return null;
        }
        if (len == lenNone) {
            return val == null ? "-" : null;
        }
        if ((val == null) || (val.length != len)) {
            return null;
        }
        return hex(val);
    }

    /**
     * check a payload field against the definition
     *
     * @param alg algorithm id
     * @param table table
     * @param s text
     * @return true if valid
     */
    public static boolean payloadValid(int alg, String table, String s) {
        int len = payloadLen(alg, table);
        if (len == lenUndefined) {
            return false;
        }
        if (len == lenNone) {
            return "-".equals(s);
        }
        return parseHex(s, len) != null;
    }

    private static String act(boolean del) {
        return del ? "_del " : "_add ";
    }

    /**
     * encode a potport message
     *
     * @param del true to delete
     * @param op operation number
     * @param port port id
     * @param algs algorithms accepted on the port
     * @return line, null if invalid
     */
    public static String encodePort(boolean del, long op, int port, int[] algs) {
        if ((algs == null) || (algs.length < 1)) {
            return null;
        }
        String a = "";
        for (int i = 0; i < algs.length; i++) {
            a += "," + alg2str(algs[i]);
        }
        return tabPort + act(del) + op + " " + port + " " + a.substring(1);
    }

    /**
     * encode a potkey message
     *
     * @param del true to delete
     * @param op operation number
     * @param vrf vrf id
     * @param profile profile id
     * @param alg algorithm id
     * @param epoch epoch
     * @param val payload, null for none
     * @return line, null if invalid
     */
    public static String encodeKey(boolean del, long op, int vrf, int profile, int alg, int epoch, byte[] val) {
        String p = payload(alg, tabKey, val);
        if ((p == null) || (profile == 0) || (epoch < 0) || (epoch > 255)) {
            return null;
        }
        return tabKey + act(del) + op + " " + vrf + " " + dec(profile) + " " + alg2str(alg) + " " + epoch + " " + p;
    }

    /**
     * encode a potprof message
     *
     * @param del true to delete
     * @param op operation number
     * @param vrf vrf id
     * @param profile profile id
     * @param alg algorithm id
     * @param epoch epoch
     * @param policy policy, monitor or enforce
     * @param routeId routeid, 16 bytes
     * @param val verifier material
     * @return line, null if invalid
     */
    public static String encodeProf(boolean del, long op, int vrf, int profile, int alg, int epoch, int policy, byte[] routeId, byte[] val) {
        String p = payload(alg, tabProf, val);
        if ((p == null) || (profile == 0) || (epoch < 0) || (epoch > 255) || (routeId == null) || (routeId.length != 16)) {
            return null;
        }
        if ((policy != potCapability.polMonitor) && (policy != potCapability.polEnforce)) {
            return null;
        }
        return tabProf + act(del) + op + " " + vrf + " " + dec(profile) + " " + alg2str(alg) + " " + epoch + " "
                + potCapability.policy2string(policy) + " " + hex(routeId) + " " + p;
    }

    /**
     * encode the pot fields appended to the polroute arguments of a potroute
     * message
     *
     * @param profile profile id
     * @param alg algorithm id
     * @param epoch epoch
     * @param val initial body
     * @return text, null if invalid
     */
    public static String encodeRouteTail(int profile, int alg, int epoch, byte[] val) {
        String m = initMode(alg);
        String p = payload(alg, tabRoute4, val);
        if ((m == null) || (p == null) || (profile == 0) || (epoch < 0) || (epoch > 255)) {
            return null;
        }
        return dec(profile) + " " + alg2str(alg) + " " + epoch + " " + m + " " + p;
    }

    /**
     * one acknowledgement from a dataplane
     */
    public static class state {

        /**
         * table acknowledged
         */
        public String table;

        /**
         * operation number
         */
        public long op;

        /**
         * key of the entry: port, or vrf profile algorithm epoch
         */
        public String key;

        /**
         * true for ok, false for fail
         */
        public boolean ok;

        /**
         * reason of a fail
         */
        public String reason = "";

    }

    /**
     * the key a table uses in acknowledgements and in the tracker
     *
     * @param table table
     * @param port port, for potport
     * @param vrf vrf id
     * @param profile profile id
     * @param alg algorithm id
     * @param epoch epoch
     * @return key text
     */
    public static String key(String table, int port, int vrf, int profile, int alg, int epoch) {
        if (table.equals(tabPort)) {
            return port + " - - -";
        }
        return vrf + " " + dec(profile) + " " + alg2str(alg) + " " + epoch;
    }

    /**
     * parse an acknowledgement; the line starts after the word potstate
     *
     * @param s words after potstate
     * @return acknowledgement, null if invalid
     */
    public static state parseState(String s) {
        String[] w = s.trim().split(" ");
        if (w.length < 7) {
            return null;
        }
        state r = new state();
        r.table = w[0];
        boolean port = r.table.equals(tabPort);
        if (!port && !r.table.equals(tabKey) && !r.table.equals(tabProf) && !r.table.equals(tabRoute4) && !r.table.equals(tabRoute6)) {
            return null;
        }
        r.op = parseDec(w[1], 0xffffffffL);
        if (r.op < 1) {
            return null;
        }
        if (port) {
            if ((parseDec(w[2], 0xffffffffL) < 0) || !w[3].equals("-") || !w[4].equals("-") || !w[5].equals("-")) {
                return null;
            }
        } else {
            if ((parseDec(w[2], 0xffffffffL) < 0) || (parseDec(w[3], 0xffffffffL) < 1) || (parseAlg(w[4]) < 0) || (parseDec(w[5], 255) < 0)) {
                return null;
            }
        }
        r.key = w[2] + " " + w[3] + " " + w[4] + " " + w[5];
        if (w[6].equals("ok")) {
            if (w.length != 7) {
                return null;
            }
            r.ok = true;
            return r;
        }
        if (!w[6].equals("fail") || (w.length < 8)) {
            return null;
        }
        r.ok = false;
        for (int i = 7; i < w.length; i++) {
            r.reason += " " + w[i];
        }
        r.reason = r.reason.trim();
        return r;
    }

}
