package org.freertr.pot;

import java.util.Map;
import java.util.TreeMap;

/**
 * installation state of proof of transit entries on one dataplane
 * connection, driven by potstate acknowledgements (ADR-0006 section 5)
 *
 * an entry is identified by its table and its port, or its vrf and profile;
 * the algorithm and epoch are part of each operation, so an epoch change
 * replaces the entry atomically (ADR-0006 section 10) and an answer must echo
 * the full key of its operation
 *
 * an entry is installed only when the dataplane acknowledged the last
 * operation sent for it with ok; anything else (no answer yet, a failure, a
 * timeout, a reconnection) leaves it not installed, and the callers fall
 * back to the software path or drop
 *
 * @author Everson
 */
public class potInstall {

    /**
     * sent, no answer yet
     */
    public final static int stPending = 1;

    /**
     * acknowledged with ok
     */
    public final static int stInstalled = 2;

    /**
     * acknowledged with fail
     */
    public final static int stFailed = 3;

    /**
     * no answer within the timeout
     */
    public final static int stNoAck = 4;

    /**
     * deletion acknowledged with ok
     */
    public final static int stDeleted = 5;

    /**
     * one entry
     */
    public static class entry {

        /**
         * last operation sent
         */
        public long op;

        /**
         * full key of the last operation
         */
        public String key;

        /**
         * what tells apart entries with the same key, the prefix of a
         * potroute; null for the other tables
         */
        public String sub;

        /**
         * true if the last operation deletes
         */
        public boolean delete;

        /**
         * state
         */
        public int state;

        /**
         * reason of a failure
         */
        public String reason = "";

        /**
         * time the last operation was sent
         */
        public long sent;

    }

    private long nextOp = 1;

    private final Map<String, entry> entries = new TreeMap<String, entry>();

    /**
     * answers for an operation that is not the last one of its key, or that
     * was already answered
     */
    public long cntStale;

    /**
     * answers for an operation never sent on this connection
     */
    public long cntUnknown;

    /**
     * answers whose key does not match the operation
     */
    public long cntMismatch;

    /**
     * operations without answer within the timeout
     */
    public long cntNoAck;

    /**
     * operations answered with fail
     */
    public long cntFail;

    /**
     * operations answered with ok
     */
    public long cntOk;

    private final Map<Long, String> opKeys = new TreeMap<Long, String>();

    private final Map<Long, Long> opTimes = new TreeMap<Long, Long>();

    private final Map<Long, String> opNames = new TreeMap<Long, String>();

    private static String name(String table, String key) {
        String[] w = key.split(" ");
        if (w.length < 2) {
            return table + " " + key;
        }
        return table + " " + w[0] + " " + w[1];
    }

    private static String full(String table, String key) {
        return table + " " + key;
    }

    /**
     * register an operation before it is sent
     *
     * @param table table
     * @param key key, from potMsg.key
     * @param delete true for a deletion
     * @param now current time
     * @return operation number to put in the message
     */
    public synchronized long send(String table, String key, boolean delete, long now) {
        return send(table, key, null, delete, now);
    }

    private static String name(String table, String key, String sub) {
        String n = name(table, key);
        if (sub == null) {
            return n;
        }
        return n + " " + sub;
    }

    /**
     * register an operation before it is sent, for an entry that the answer
     * does not name in full: a potroute answer carries the profile, not the
     * prefix, so the operation number tells the prefixes apart
     *
     * @param table table
     * @param key key, from potMsg.key
     * @param sub what tells apart entries with the same key, null for none
     * @param delete true for a deletion
     * @param now current time
     * @return operation number to put in the message
     */
    public synchronized long send(String table, String key, String sub, boolean delete, long now) {
        long op = nextOp++;
        String n = name(table, key, sub);
        entry e = entries.get(n);
        if (e == null) {
            e = new entry();
            entries.put(n, e);
        }
        e.op = op;
        e.key = key;
        e.sub = sub;
        e.delete = delete;
        e.state = stPending;
        e.reason = "";
        e.sent = now;
        opKeys.put(op, full(table, key));
        opTimes.put(op, now);
        opNames.put(op, n);
        return op;
    }

    /**
     * result of an acknowledgement: applied to its entry
     */
    public final static int ackApplied = 0;

    /**
     * result of an acknowledgement: for an older operation, ignored
     */
    public final static int ackStale = 1;

    /**
     * result of an acknowledgement: unknown operation, ignored
     */
    public final static int ackUnknown = 2;

    /**
     * result of an acknowledgement: key does not match, ignored
     */
    public final static int ackMismatch = 3;

    /**
     * apply an acknowledgement
     *
     * @param st acknowledgement from potMsg.parseState
     * @return ackApplied, ackStale, ackUnknown or ackMismatch
     */
    public synchronized int ack(potMsg.state st) {
        String f = opKeys.get(st.op);
        if (f == null) {
            cntUnknown++;
            return ackUnknown;
        }
        if (!f.equals(full(st.table, st.key))) {
            cntMismatch++;
            return ackMismatch;
        }
        String n = opNames.get(st.op);
        entry e = (n == null) ? null : entries.get(n);
        if ((e == null) || (e.op != st.op)) {
            cntStale++;
            return ackStale;
        }
        if (e.state != stPending) {
            cntStale++;
            return ackStale;
        }
        if (!st.ok) {
            cntFail++;
            e.state = stFailed;
            e.reason = st.reason;
            return ackApplied;
        }
        cntOk++;
        e.state = e.delete ? stDeleted : stInstalled;
        return ackApplied;
    }

    /**
     * expire operations without answer
     *
     * @param now current time
     * @param timeout milliseconds to wait for an answer
     * @return number of operations expired
     */
    public synchronized int expire(long now, long timeout) {
        int n = 0;
        for (entry e : entries.values()) {
            if (e.state != stPending) {
                continue;
            }
            if ((now - e.sent) < timeout) {
                continue;
            }
            e.state = stNoAck;
            e.reason = "no-ack";
            cntNoAck++;
            n++;
        }
        Long[] ops = opTimes.keySet().toArray(new Long[0]);
        for (int i = 0; i < ops.length; i++) {
            if ((now - opTimes.get(ops[i])) < timeout) {
                continue;
            }
            opTimes.remove(ops[i]);
            opKeys.remove(ops[i]);
            opNames.remove(ops[i]);
        }
        return n;
    }

    /**
     * forget everything, the connection was lost or restarted; operation
     * numbers keep increasing, so an answer from the old connection can
     * never match
     */
    public synchronized void reset() {
        entries.clear();
        opKeys.clear();
        opTimes.clear();
        opNames.clear();
    }

    /**
     * forget the entries of a sub key in a vrf, the route left offload: an
     * answer that still comes for them is stale
     *
     * @param table table
     * @param vrf vrf, the first word of the key
     * @param sub what tells the entries apart
     * @return number of entries forgotten
     */
    public synchronized int forget(String table, int vrf, String sub) {
        String[] ns = entries.keySet().toArray(new String[0]);
        int n = 0;
        for (int i = 0; i < ns.length; i++) {
            entry e = entries.get(ns[i]);
            if ((e.sub == null) || !e.sub.equals(sub)) {
                continue;
            }
            if (!ns[i].startsWith(table + " " + vrf + " ")) {
                continue;
            }
            entries.remove(ns[i]);
            n++;
        }
        return n;
    }

    /**
     * check if an entry is installed
     *
     * @param table table
     * @param key key
     * @return true only if the last operation was an addition acknowledged
     * with ok
     */
    public synchronized boolean installed(String table, String key) {
        return installed(table, key, null);
    }

    /**
     * check if an entry is installed
     *
     * @param table table
     * @param key key
     * @param sub what tells apart entries with the same key, null for none
     * @return true only if the last operation was an addition acknowledged
     * with ok
     */
    public synchronized boolean installed(String table, String key, String sub) {
        entry e = entries.get(name(table, key, sub));
        if (e == null) {
            return false;
        }
        return (e.state == stInstalled) && !e.delete && key.equals(e.key);
    }

    /**
     * get the state of an entry
     *
     * @param table table
     * @param key key
     * @return copy of the entry, null if never sent
     */
    public synchronized entry get(String table, String key) {
        return get(table, key, null);
    }

    /**
     * get the state of an entry
     *
     * @param table table
     * @param key key
     * @param sub what tells apart entries with the same key, null for none
     * @return copy of the entry, null if never sent
     */
    public synchronized entry get(String table, String key, String sub) {
        entry e = entries.get(name(table, key, sub));
        if (e == null) {
            return null;
        }
        entry r = new entry();
        r.op = e.op;
        r.key = e.key;
        r.sub = e.sub;
        r.delete = e.delete;
        r.state = e.state;
        r.reason = e.reason;
        r.sent = e.sent;
        return r;
    }

    /**
     * list the entries
     *
     * @return one row per entry: table, full key, state, operation, reason
     */
    public synchronized java.util.List<String[]> list() {
        java.util.List<String[]> res = new java.util.ArrayList<String[]>();
        for (Map.Entry<String, entry> m : entries.entrySet()) {
            entry e = m.getValue();
            String tab = m.getKey().split(" ")[0];
            res.add(new String[]{tab, e.sub == null ? e.key : e.key + " " + e.sub, (e.delete && (e.state == stPending)) ? "deleting" : state2string(e.state), "" + e.op, e.reason.length() < 1 ? "-" : e.reason});
        }
        return res;
    }

    /**
     * get the counters
     *
     * @return ok, fail, no-ack, stale, unknown, mismatch
     */
    public synchronized String getCounters() {
        return cntOk + "|" + cntFail + "|" + cntNoAck + "|" + cntStale + "|" + cntUnknown + "|" + cntMismatch;
    }

    /**
     * name of a state
     *
     * @param st state
     * @return name
     */
    public static String state2string(int st) {
        switch (st) {
            case stPending:
                return "pending";
            case stInstalled:
                return "installed";
            case stFailed:
                return "failed";
            case stNoAck:
                return "no-ack";
            case stDeleted:
                return "deleted";
            default:
                return "unknown";
        }
    }

}
