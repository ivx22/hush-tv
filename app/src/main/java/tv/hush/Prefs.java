package tv.hush;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;

final class Prefs {
    static final String BLOCK = "custom_block", ALLOW = "custom_allow";

    private static SharedPreferences sp;
    private static volatile Boolean filtering;

    private Prefs() {}

    static synchronized SharedPreferences get(Context c) {
        if (sp == null) sp = c.getApplicationContext().getSharedPreferences("hush", Context.MODE_PRIVATE);
        return sp;
    }

    /** Read on every lookup, so it is cached. */
    static boolean filtering(Context c) {
        Boolean f = filtering;
        if (f == null) filtering = f = get(c).getBoolean("filtering", true);
        return f;
    }

    static void setFiltering(Context c, boolean on) {
        filtering = on;
        get(c).edit().putBoolean("filtering", on).apply();
    }

    /** Also catch lookups that apps send straight to public DNS servers. */
    static boolean bypassProtection(Context c) {
        return get(c).getBoolean("bypass_protection", true);
    }

    static void setBypassProtection(Context c, boolean on) {
        get(c).edit().putBoolean("bypass_protection", on).apply();
    }

    static boolean wantRunning(Context c) {
        return get(c).getBoolean("want_running", false);
    }

    static void setWantRunning(Context c, boolean on) {
        get(c).edit().putBoolean("want_running", on).apply();
    }

    static String upstream(Context c) {
        return get(c).getString("upstream", "cloudflare");
    }

    static void setUpstream(Context c, String id) {
        get(c).edit().putString("upstream", id).apply();
    }

    /** 0 = never, otherwise the number of hours between automatic list updates. */
    static int autoUpdateHours(Context c) {
        return get(c).getInt("auto_update_hours", 24);
    }

    static void setAutoUpdateHours(Context c, int hours) {
        get(c).edit().putInt("auto_update_hours", hours).apply();
    }

    static long lastUpdateAll(Context c) {
        return get(c).getLong("last_update_all", 0);
    }

    static void setLastUpdateAll(Context c, long t) {
        get(c).edit().putLong("last_update_all", t).apply();
    }

    static Set<String> rules(Context c, String key) {
        return new TreeSet<>(get(c).getStringSet(key, new HashSet<>()));
    }

    static void setRules(Context c, String key, Set<String> v) {
        get(c).edit().putStringSet(key, new HashSet<>(v)).apply();
    }

    static long totalQueries(Context c) {
        return get(c).getLong("total_queries", 0);
    }

    static long totalBlocked(Context c) {
        return get(c).getLong("total_blocked", 0);
    }

    static synchronized void addTotals(Context c, long queries, long blocked) {
        if (queries == 0 && blocked == 0) return;
        SharedPreferences p = get(c);
        p.edit().putLong("total_queries", p.getLong("total_queries", 0) + queries)
                .putLong("total_blocked", p.getLong("total_blocked", 0) + blocked).apply();
    }
}

/** Where allowed lookups are sent, encrypted (DNS-over-HTTPS). IP URLs, so no lookup is needed first. */
final class Upstream {
    final String id, name, shortName, url, ip;

    private Upstream(String id, String name, String shortName, String url, String ip) {
        this.id = id;
        this.name = name;
        this.shortName = shortName;
        this.url = url;
        this.ip = ip;
    }

    static final Upstream[] ALL = {
            new Upstream("cloudflare", "Cloudflare 1.1.1.1  (fastest, private)", "Cloudflare", "https://1.1.1.1/dns-query", "1.1.1.1"),
            new Upstream("quad9", "Quad9 9.9.9.9  (also blocks malware)", "Quad9", "https://9.9.9.9/dns-query", "9.9.9.9"),
            new Upstream("google", "Google 8.8.8.8", "Google", "https://8.8.8.8/dns-query", "8.8.8.8"),
            new Upstream("adguard", "AdGuard 94.140.14.14  (a second ad filter)", "AdGuard", "https://94.140.14.14/dns-query", "94.140.14.14"),
    };

    static Upstream byId(String id) {
        for (Upstream u : ALL) if (u.id.equals(id)) return u;
        return ALL[0];
    }

    static int indexOf(String id) {
        for (int i = 0; i < ALL.length; i++) if (ALL[i].id.equals(id)) return i;
        return 0;
    }
}
