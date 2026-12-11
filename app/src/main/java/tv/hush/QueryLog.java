package tv.hush;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** The live log (last 1,000 lookups) and counters, like uBlock's logger. */
final class QueryLog {
    static final class Entry {
        final long time;
        final String app, domain;
        final String via; // public DNS server the app tried to use directly, or null
        final int qtype, verdict, ms;

        Entry(long time, String app, String domain, String via, int qtype, int verdict, int ms) {
            this.time = time;
            this.app = app;
            this.domain = domain;
            this.via = via;
            this.qtype = qtype;
            this.verdict = verdict;
            this.ms = ms;
        }
    }

    private static final int CAP = 1000, MAX_KEYS = 20_000;
    private static final Entry[] ring = new Entry[CAP];
    private static int head, count;
    private static long queries, blocked, savedQueries, savedBlocked;
    private static final HashMap<String, Integer> blockedDomains = new HashMap<>();
    private static final HashMap<String, Integer> blockedApps = new HashMap<>();
    static volatile long version;

    private QueryLog() {}

    static synchronized void add(Entry e) {
        ring[head] = e;
        head = (head + 1) % CAP;
        if (count < CAP) count++;
        queries++;
        if (Filter.isBlocked(e.verdict)) {
            blocked++;
            bump(blockedDomains, e.domain);
            bump(blockedApps, e.app);
        }
        version++;
    }

    private static void bump(HashMap<String, Integer> m, String k) {
        Integer v = m.get(k);
        if (v != null) m.put(k, v + 1);
        else if (m.size() < MAX_KEYS) m.put(k, 1);
    }

    /** Newest first. */
    static synchronized List<Entry> snapshot(boolean blockedOnly, int max) {
        List<Entry> out = new ArrayList<>();
        for (int i = 0; i < count && out.size() < max; i++) {
            Entry e = ring[(head - 1 - i + CAP) % CAP];
            if (!blockedOnly || Filter.isBlocked(e.verdict)) out.add(e);
        }
        return out;
    }

    static synchronized List<Map.Entry<String, Integer>> top(boolean apps, int n) {
        List<Map.Entry<String, Integer>> l = new ArrayList<>((apps ? blockedApps : blockedDomains).entrySet());
        java.util.Collections.sort(l, (a, b) -> b.getValue() - a.getValue());
        List<Map.Entry<String, Integer>> out = new ArrayList<>();
        for (int i = 0; i < Math.min(n, l.size()); i++) {
            out.add(new java.util.AbstractMap.SimpleImmutableEntry<>(l.get(i).getKey(), l.get(i).getValue()));
        }
        return out;
    }

    static synchronized void clear() {
        java.util.Arrays.fill(ring, null);
        head = count = 0;
        version++;
    }

    /** Adds what was counted since the last call to the all-time totals. */
    static synchronized void persist(Context c) {
        Prefs.addTotals(c, queries - savedQueries, blocked - savedBlocked);
        savedQueries = queries;
        savedBlocked = blocked;
    }

    static synchronized long totalQueries(Context c) {
        return Prefs.totalQueries(c) + queries - savedQueries;
    }

    static synchronized long totalBlocked(Context c) {
        return Prefs.totalBlocked(c) + blocked - savedBlocked;
    }

    static synchronized long sessionBlocked() {
        return blocked;
    }
}

/** uid -> app name, for the log. */
final class AppNames {
    private static final ConcurrentHashMap<Integer, String> cache = new ConcurrentHashMap<>();

    private AppNames() {}

    static String label(Context c, int uid) {
        if (uid < 0) return "Unknown app";
        String s = cache.get(uid);
        if (s == null) {
            s = lookup(c, uid);
            cache.put(uid, s);
        }
        return s;
    }

    private static String lookup(Context c, int uid) {
        if (uid == 0) return "Android (root)";
        if (uid == 1000) return "Android system";
        if (uid == 1051) return "DNS resolver";
        PackageManager pm = c.getPackageManager();
        String[] pkgs = pm.getPackagesForUid(uid);
        if (pkgs == null || pkgs.length == 0) return uid < 10_000 ? "System (uid " + uid + ")" : "uid " + uid;
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkgs[0], 0);
            String l = pm.getApplicationLabel(ai).toString();
            return pkgs.length > 1 ? l + " (+" + (pkgs.length - 1) + ")" : l;
        } catch (PackageManager.NameNotFoundException e) {
            return pkgs[0];
        }
    }
}
