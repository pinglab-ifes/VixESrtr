package org.freertr.pot;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.freertr.addr.addrIP;
import org.freertr.addr.addrIPv4;
import org.freertr.addr.addrIPv6;
import org.freertr.addr.addrPrefix;
import org.freertr.cfg.cfgAll;
import org.freertr.cfg.cfgIfc;
import org.freertr.ip.ipFwd;
import org.freertr.ip.ipFwdIface;
import org.freertr.ip.ipFwdRoute;
import org.freertr.tab.tabRouteAttr;
import org.freertr.tab.tabRouteEntry;
import org.freertr.util.logger;

/**
 * protected prefixes of proof of transit and their guard routes (ADR-0009)
 *
 * a protected prefix is a static route whose target is a polka tunnel with a
 * pot-profile; the set comes from the configuration, so it holds while the
 * tunnel is down; while the prefix has no usable proof of transit route, a
 * guard route is selected in its table: a discard route for the prefix,
 * right after the static route in preference, so the static route wins when
 * it is usable and no covering route or other route of the prefix carries
 * it as plain ip
 *
 * @author Everson
 */
public class potGuard {

    private potGuard() {
    }

    /**
     * route attribute marking a guard route; not an ethertype, so never a
     * real attribute
     */
    public final static int marker = 0x288b5;

    /**
     * one protected prefix
     */
    public static class entry implements Comparable<entry> {

        /**
         * prefix
         */
        public addrPrefix<addrIP> prefix;

        /**
         * distance of the guard route
         */
        public int distance;

        /**
         * tunnel of the static route
         */
        public String tunnel;

        /**
         * profile of the tunnel
         */
        public String profile;

        /**
         * true if the tunnel puts proof of transit on its packets
         */
        public boolean active;

        public int compareTo(entry o) {
            return prefix.compareTo(o.prefix);
        }

    }

    private final static Map<String, long[]> drops = new TreeMap<String, long[]>();

    private final static Map<String, String> states = new TreeMap<String, String>();

    /**
     * the tunnel interface a static route points at
     *
     * @param fwd forwarder of the route
     * @param rou static route
     * @return interface, null if not a polka tunnel with a pot-profile
     */
    public static cfgIfc findTunnel(ipFwd fwd, ipFwdRoute rou) {
        if ((rou == null) || (rou.ohop) || (rou.recur != 0)) {
            return null;
        }
        boolean v4 = fwd.ipVersion == 4;
        for (int i = 0; i < cfgAll.ifaces.size(); i++) {
            cfgIfc c = cfgAll.ifaces.get(i);
            if ((c == null) || (c.tunPotProf == null) || (c.tunMode != cfgIfc.tunnelType.polka)) {
                continue;
            }
            if ((c.vrfFor == null) || ((v4 ? c.vrfFor.fwd4 : c.vrfFor.fwd6) != fwd)) {
                continue;
            }
            if (rou.iface != null) {
                ipFwdIface fi = v4 ? c.fwdIf4 : c.fwdIf6;
                if ((fi != null) && (fi.ifwNum == rou.iface.ifwNum)) {
                    return c;
                }
                continue;
            }
            if (rou.hop == null) {
                continue;
            }
            addrPrefix<addrIP> net;
            if (v4) {
                if ((c.addr4 == null) || (c.mask4 == null)) {
                    continue;
                }
                net = addrPrefix.ip4toIP(new addrPrefix<addrIPv4>(c.addr4, c.mask4.toNetmask()));
            } else {
                if ((c.addr6 == null) || (c.mask6 == null)) {
                    continue;
                }
                net = addrPrefix.ip6toIP(new addrPrefix<addrIPv6>(c.addr6, c.mask6.toNetmask()));
            }
            if (net.matches(rou.hop)) {
                return c;
            }
        }
        return null;
    }

    /**
     * compute the protected set of a forwarder from its static routes
     *
     * @param fwd forwarder
     * @return protected prefixes, sorted
     */
    public static List<entry> compute(ipFwd fwd) {
        TreeMap<addrPrefix<addrIP>, entry> res = new TreeMap<addrPrefix<addrIP>, entry>();
        for (int i = 0; i < fwd.staticU.size(); i++) {
            ipFwdRoute rou = fwd.staticU.get(i);
            if ((rou == null) || (rou.pref == null) || (rou.dist >= tabRouteAttr.distanMax)) {
                continue;
            }
            cfgIfc c = findTunnel(fwd, rou);
            if (c == null) {
                continue;
            }
            int dst = rou.dist + 1;
            if (dst >= tabRouteAttr.distanMax) {
                dst = tabRouteAttr.distanMax - 1;
            }
            entry old = res.get(rou.pref);
            if (old != null) {
                if (old.distance > dst) {
                    old.distance = dst;
                }
                old.active &= potActive(c);
                continue;
            }
            entry e = new entry();
            e.prefix = rou.pref.copyBytes();
            e.distance = dst;
            e.tunnel = c.name;
            e.profile = c.tunPotProf.name;
            e.active = potActive(c);
            res.put(e.prefix, e);
        }
        return new ArrayList<entry>(res.values());
    }

    private static boolean potActive(cfgIfc c) {
        return (c.tunPolka != null) && c.tunPolka.potActive();
    }

    /**
     * check if a static route goes into a tunnel whose proof of transit is
     * not active (policy off): it is not selected, and the guard holds its
     * prefix (ADR-0009 section 4)
     *
     * @param fwd forwarder
     * @param rou static route
     * @return true to leave the route out
     */
    public static boolean suppressed(ipFwd fwd, ipFwdRoute rou) {
        cfgIfc c = findTunnel(fwd, rou);
        if (c == null) {
            return false;
        }
        return !potActive(c);
    }

    /**
     * create the guard route of a protected prefix
     *
     * @param ntry protected prefix
     * @return route
     */
    public static tabRouteEntry<addrIP> route(entry ntry) {
        tabRouteEntry<addrIP> rou = new tabRouteEntry<addrIP>();
        rou.prefix = ntry.prefix.copyBytes();
        rou.best.rouTyp = tabRouteAttr.routeType.staticRoute;
        rou.best.distance = ntry.distance;
        rou.best.attribAs = marker;
        return rou;
    }

    /**
     * check if a route is a guard route
     *
     * @param rou route
     * @return true if it is
     */
    public static boolean isGuard(tabRouteEntry<addrIP> rou) {
        if (rou == null) {
            return false;
        }
        return (rou.best.attribAs == marker) && (rou.best.iface == null) && (rou.best.nextHop == null) && (rou.best.rouTyp == tabRouteAttr.routeType.staticRoute);
    }

    /**
     * find a protected prefix
     *
     * @param fwd forwarder
     * @param pfx prefix
     * @return entry, null if not protected
     */
    public static entry find(ipFwd fwd, addrPrefix<addrIP> pfx) {
        if ((fwd == null) || (pfx == null)) {
            return null;
        }
        List<entry> lst = fwd.potGuarded;
        for (int i = 0; i < lst.size(); i++) {
            entry e = lst.get(i);
            if (e.prefix.compareTo(pfx) == 0) {
                return e;
            }
        }
        return null;
    }

    private static String key(ipFwd fwd, addrPrefix<addrIP> pfx) {
        return fwd.vrfName + " " + addrPrefix.ip2str(pfx);
    }

    /**
     * count a packet dropped by java under a guard route
     *
     * @param fwd forwarder
     * @param pfx prefix of the guard
     */
    public static void countDrop(ipFwd fwd, addrPrefix<addrIP> pfx) {
        String k = key(fwd, pfx);
        synchronized (drops) {
            long[] c = drops.get(k);
            if (c == null) {
                c = new long[1];
                drops.put(k, c);
            }
            c[0]++;
        }
    }

    /**
     * packets dropped by java under a guard route
     *
     * @param fwd forwarder
     * @param pfx prefix
     * @return count
     */
    public static long getDrops(ipFwd fwd, addrPrefix<addrIP> pfx) {
        synchronized (drops) {
            long[] c = drops.get(key(fwd, pfx));
            if (c == null) {
                return 0;
            }
            return c[0];
        }
    }

    /**
     * clear the counters
     */
    public static void clearDrops() {
        synchronized (drops) {
            drops.clear();
        }
    }

    /**
     * record the state of a protected prefix in java's table, logging every
     * change
     *
     * @param fwd forwarder
     * @param pfx prefix
     * @param state new state
     */
    public static void javaState(ipFwd fwd, addrPrefix<addrIP> pfx, String state) {
        String k = key(fwd, pfx);
        String old;
        synchronized (states) {
            old = states.put(k, state);
        }
        if (state.equals(old)) {
            return;
        }
        logger.info("pot protect " + k + " java " + ((old == null) ? "none" : old) + " -> " + state);
    }

    /**
     * the state of a protected prefix in java's table
     *
     * @param fwd forwarder
     * @param pfx prefix
     * @return state: pot, guard, none or other-type
     */
    public static String javaStateOf(ipFwd fwd, addrPrefix<addrIP> pfx) {
        synchronized (states) {
            String s = states.get(key(fwd, pfx));
            if (s == null) {
                return "none";
            }
            return s;
        }
    }

    /**
     * forget the java state of prefixes no longer protected
     *
     * @param fwd forwarder
     * @param keep protected set
     */
    public static void javaForget(ipFwd fwd, List<entry> keep) {
        String pre = fwd.vrfName + " ";
        synchronized (states) {
            String[] ks = states.keySet().toArray(new String[0]);
            for (int i = 0; i < ks.length; i++) {
                if (!ks[i].startsWith(pre)) {
                    continue;
                }
                boolean fnd = false;
                for (int o = 0; o < keep.size(); o++) {
                    if (ks[i].equals(key(fwd, keep.get(o).prefix))) {
                        fnd = true;
                        break;
                    }
                }
                if (fnd) {
                    continue;
                }
                states.remove(ks[i]);
                logger.info("pot protect " + ks[i] + " left the protected set");
            }
        }
    }

}
