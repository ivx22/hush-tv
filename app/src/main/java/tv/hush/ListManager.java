package tv.hush;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One filter list, like an entry in uBlock's "Filter lists" pane. */
final class FilterList {
    String id, name, description, url;
    boolean builtin, enabled;
    int domains, allows;
    long lastUpdated, lastChecked, checksum;
    String etag, lastModified, lastError;

    JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id).put("name", name).put("description", description).put("url", url)
                .put("builtin", builtin).put("enabled", enabled)
                .put("domains", domains).put("allows", allows)
                .put("lastUpdated", lastUpdated).put("lastChecked", lastChecked).put("checksum", checksum);
        if (etag != null) o.put("etag", etag);
        if (lastModified != null) o.put("lastModified", lastModified);
        if (lastError != null) o.put("lastError", lastError);
        return o;
    }

    static FilterList fromJson(JSONObject o) {
        FilterList f = new FilterList();
        f.id = o.optString("id");
        f.name = o.optString("name");
        f.description = o.optString("description");
        f.url = o.optString("url");
        f.builtin = o.optBoolean("builtin");
        f.enabled = o.optBoolean("enabled");
        f.domains = o.optInt("domains");
        f.allows = o.optInt("allows");
        f.lastUpdated = o.optLong("lastUpdated");
        f.lastChecked = o.optLong("lastChecked");
        f.checksum = o.optLong("checksum");
        f.etag = o.has("etag") ? o.optString("etag") : null;
        f.lastModified = o.has("lastModified") ? o.optString("lastModified") : null;
        f.lastError = o.has("lastError") ? o.optString("lastError") : null;
        return f;
    }

    FilterList copy() {
        try {
            return fromJson(toJson());
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }
}

/**
 * Downloads, parses and stores filter lists. "Update" asks each server whether the list changed
 * (ETag / Last-Modified) and only downloads what is newer; "force" re-downloads everything.
 * A failed download keeps the previous copy, so protection never drops during an update.
 */
final class ListManager {
    static final int UPDATED = 0, UNCHANGED = 1, FAILED = 2;

    static volatile boolean updating;
    static volatile String status = "";

    private static final String H = "https://raw.githubusercontent.com/";
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static List<FilterList> cache;

    private ListManager() {}

    private static FilterList def(String id, String name, String desc, String url, boolean on) {
        FilterList f = new FilterList();
        f.id = id;
        f.name = name;
        f.description = desc;
        f.url = url;
        f.builtin = true;
        f.enabled = on;
        return f;
    }

    private static List<FilterList> defaults() {
        List<FilterList> l = new ArrayList<>();
        l.add(def("hagezi-pro", "HaGeZi Multi PRO",
                "Ads, trackers, telemetry, malware and scams. The main list.",
                H + "hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt", true));
        l.add(def("peter-lowe", "Peter Lowe's ad & tracking list",
                "Classic ad-server list, on by default in uBlock Origin.",
                "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext", true));
        l.add(def("smarttv", "Smart-TV telemetry",
                "TV and streaming-box makers phoning home (Perflyst).",
                H + "Perflyst/PiHoleBlocklist/master/SmartTV.txt", true));
        l.add(def("android-tracking", "Android tracking",
                "Analytics and tracking SDKs inside Android apps (Perflyst).",
                H + "Perflyst/PiHoleBlocklist/master/android-tracking.txt", true));
        l.add(def("hagezi-tif-mini", "HaGeZi Threat Intelligence (mini)",
                "Malware, phishing and scam domains.",
                H + "hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt", false));
        l.add(def("adguard-dns", "AdGuard DNS filter",
                "AdGuard's own DNS blocklist. Overlaps a lot with HaGeZi.",
                "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", false));
        l.add(def("oisd-small", "OISD small",
                "Popular list tuned to break as little as possible.",
                "https://small.oisd.nl/", false));
        l.add(def("hagezi-light", "HaGeZi Light",
                "Gentler. Use instead of PRO if an app stops working.",
                H + "hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt", false));
        l.add(def("stevenblack", "StevenBlack unified hosts",
                "Ads and malware hosts file.",
                H + "StevenBlack/hosts/master/hosts", false));
        l.add(def("ublock-privacy", "uBlock filters – Privacy",
                "uBlock Origin's privacy list (only its whole-domain rules apply to a TV).",
                "https://ublockorigin.github.io/uAssets/filters/privacy.min.txt", false));
        return l;
    }

    static File dir(Context c) {
        File d = new File(c.getFilesDir(), "lists");
        if (!d.exists()) //noinspection ResultOfMethodCallIgnored
            d.mkdirs();
        return d;
    }

    static File blockFile(Context c, String id) {
        return new File(dir(c), id + ".block");
    }

    static File allowFile(Context c, String id) {
        return new File(dir(c), id + ".allow");
    }

    private static File stateFile(Context c) {
        return new File(c.getFilesDir(), "lists.json");
    }

    private static void ensure(Context c) {
        if (cache != null) return;
        List<FilterList> l = new ArrayList<>();
        File f = stateFile(c);
        if (f.exists()) {
            try (FileInputStream in = new FileInputStream(f)) {
                byte[] b = new byte[(int) f.length()];
                int off = 0;
                while (off < b.length) {
                    int r = in.read(b, off, b.length - off);
                    if (r < 0) break;
                    off += r;
                }
                JSONArray a = new JSONArray(new String(b, 0, off, StandardCharsets.UTF_8));
                for (int i = 0; i < a.length(); i++) l.add(FilterList.fromJson(a.getJSONObject(i)));
            } catch (Exception ignored) {
                l.clear();
            }
        }
        // Add any built-in list this version knows about but the saved state doesn't.
        for (FilterList d : defaults()) {
            boolean have = false;
            for (FilterList x : l) if (x.id.equals(d.id)) { have = true; break; }
            if (!have) l.add(d);
        }
        cache = l;
    }

    private static void save(Context c) {
        try {
            JSONArray a = new JSONArray();
            for (FilterList f : cache) a.put(f.toJson());
            File tmp = new File(stateFile(c).getPath() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(a.toString().getBytes(StandardCharsets.UTF_8));
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.renameTo(stateFile(c));
        } catch (Exception ignored) {
        }
    }

    static synchronized List<FilterList> snapshot(Context c) {
        ensure(c);
        List<FilterList> out = new ArrayList<>();
        for (FilterList f : cache) out.add(f.copy());
        return out;
    }

    private static FilterList find(String id) {
        for (FilterList f : cache) if (f.id.equals(id)) return f;
        return null;
    }

    static synchronized boolean anyDownloaded(Context c) {
        ensure(c);
        for (FilterList f : cache) if (f.enabled && f.lastUpdated > 0) return true;
        return false;
    }

    static void setEnabled(Context c, String id, boolean on) {
        boolean needDownload;
        synchronized (ListManager.class) {
            ensure(c);
            FilterList f = find(id);
            if (f == null) return;
            f.enabled = on;
            needDownload = on && f.lastUpdated == 0;
            save(c);
        }
        if (needDownload) updateOneAsync(c, id, false);
        else FilterStore.reloadAsync(c);
    }

    static FilterList addCustom(Context c, String url) {
        FilterList f = new FilterList();
        f.id = "custom-" + Long.toString(System.currentTimeMillis(), 36);
        f.url = url;
        f.enabled = true;
        f.builtin = false;
        f.description = "Added by you";
        try {
            URL u = new URL(url);
            String path = u.getPath();
            String last = path.substring(path.lastIndexOf('/') + 1);
            f.name = u.getHost() + (last.isEmpty() ? "" : " – " + last);
        } catch (Exception e) {
            f.name = url;
        }
        synchronized (ListManager.class) {
            ensure(c);
            cache.add(f);
            save(c);
        }
        updateOneAsync(c, f.id, true);
        return f;
    }

    static void remove(Context c, String id) {
        synchronized (ListManager.class) {
            ensure(c);
            FilterList f = find(id);
            if (f == null || f.builtin) return;
            cache.remove(f);
            save(c);
        }
        //noinspection ResultOfMethodCallIgnored
        blockFile(c, id).delete();
        //noinspection ResultOfMethodCallIgnored
        allowFile(c, id).delete();
        FilterStore.reloadAsync(c);
    }

    /** Automatic updates, called by the service every few minutes. */
    static void maybeAutoUpdate(Context c) {
        if (updating) return;
        if (!anyDownloaded(c)) {
            updateAllAsync(c, false);
            return;
        }
        int hours = Prefs.autoUpdateHours(c);
        if (hours > 0 && System.currentTimeMillis() - Prefs.lastUpdateAll(c) >= hours * 3_600_000L) {
            updateAllAsync(c, false);
        }
    }

    static boolean updateAllAsync(Context c, boolean force) {
        if (updating) return false;
        updating = true;
        status = "Starting update…";
        Context app = c.getApplicationContext();
        IO.execute(() -> {
            try {
                updateAll(app, force);
            } finally {
                updating = false;
            }
        });
        return true;
    }

    static void updateOneAsync(Context c, String id, boolean force) {
        Context app = c.getApplicationContext();
        IO.execute(() -> {
            updating = true;
            try {
                FilterList f = null;
                for (FilterList x : snapshot(app)) if (x.id.equals(id)) f = x;
                if (f == null) return;
                status = "Downloading " + f.name + "…";
                int r = updateOne(app, f, force);
                apply(app, f);
                FilterStore.reload(app);
                status = f.name + ": " + (r == UPDATED ? "updated to the latest version, " + Ui.num(f.domains) + " domains"
                        : r == UNCHANGED ? "already the latest version"
                        : "update failed (" + f.lastError + ")");
            } finally {
                updating = false;
            }
        });
    }

    private static void updateAll(Context c, boolean force) {
        List<FilterList> todo = new ArrayList<>();
        for (FilterList f : snapshot(c)) if (f.enabled) todo.add(f);
        int updated = 0, unchanged = 0, failed = 0;
        for (int i = 0; i < todo.size(); i++) {
            FilterList f = todo.get(i);
            status = String.format(Locale.US, "%s %d of %d: %s…",
                    force ? "Re-downloading" : "Checking for a newer version", i + 1, todo.size(), f.name);
            int r = updateOne(c, f, force);
            apply(c, f);
            if (r == UPDATED) updated++;
            else if (r == UNCHANGED) unchanged++;
            else failed++;
        }
        FilterStore.reload(c);
        Prefs.setLastUpdateAll(c, System.currentTimeMillis());
        StringBuilder sb = new StringBuilder("Lists checked ").append(Ui.clock(System.currentTimeMillis())).append(": ");
        sb.append(updated).append(" updated to a newer version, ").append(unchanged).append(" already the latest");
        if (failed > 0) sb.append(", ").append(failed).append(" failed (old copy kept)");
        sb.append(". Now blocking ").append(Ui.num(FilterStore.current.listBlock.size())).append(" domains.");
        status = sb.toString();
    }

    private static synchronized void apply(Context c, FilterList updated) {
        ensure(c);
        FilterList f = find(updated.id);
        if (f == null) return;
        f.domains = updated.domains;
        f.allows = updated.allows;
        f.lastUpdated = updated.lastUpdated;
        f.lastChecked = updated.lastChecked;
        f.checksum = updated.checksum;
        f.etag = updated.etag;
        f.lastModified = updated.lastModified;
        f.lastError = updated.lastError;
        save(c);
    }

    /** Downloads one list into f's fields and its files. Runs on the IO thread only. */
    private static int updateOne(Context c, FilterList f, boolean force) {
        File block = blockFile(c, f.id), allow = allowFile(c, f.id);
        boolean have = block.exists() && f.lastUpdated > 0;
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(f.url).openConnection();
            conn.setConnectTimeout(15_000);
            conn.setReadTimeout(30_000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "Hush-TV/1.0 (Android TV DNS filter)");
            if (have && !force) {
                if (f.etag != null) conn.setRequestProperty("If-None-Match", f.etag);
                if (f.lastModified != null) conn.setRequestProperty("If-Modified-Since", f.lastModified);
            }
            int code = conn.getResponseCode();
            f.lastChecked = System.currentTimeMillis();
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED && have) {
                f.lastError = null;
                return UNCHANGED;
            }
            if (code != HttpURLConnection.HTTP_OK) throw new IOException("server answered HTTP " + code);

            LongList b = new LongList(1 << 16), a = new LongList(64);
            String[] out = new String[1];
            long lines = 0;
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8), 1 << 16)) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (++lines > 4_000_000) throw new IOException("list is too large for this TV");
                    int t = Domains.parseRule(line, out);
                    if (t == Domains.BLOCK) b.add(Domains.hash(out[0], 0));
                    else if (t == Domains.ALLOW) a.add(Domains.hash(out[0], 0));
                }
            }
            if (b.n == 0 && a.n == 0) throw new IOException("no usable rules – is this a blocklist?");
            long[] bs = DomainSet.sortUnique(b.a, b.n), as = DomainSet.sortUnique(a.a, a.n);
            long sum = DomainSet.checksum(bs) ^ Long.rotateLeft(DomainSet.checksum(as), 1);

            f.etag = conn.getHeaderField("ETag");
            f.lastModified = conn.getHeaderField("Last-Modified");
            f.lastError = null;
            if (have && sum == f.checksum) return UNCHANGED; // downloaded again, same content

            DomainSet.write(block, bs);
            DomainSet.write(allow, as);
            f.domains = bs.length;
            f.allows = as.length;
            f.checksum = sum;
            f.lastUpdated = System.currentTimeMillis();
            return UPDATED;
        } catch (Exception e) {
            f.lastError = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            return FAILED;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
}
