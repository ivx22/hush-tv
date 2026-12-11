package tv.hush;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Domain names: validation, hashing and filter-rule parsing. */
final class Domains {
    static final int NONE = 0, BLOCK = 1, ALLOW = 2;

    private static final Set<String> IGNORED = new HashSet<>(Arrays.asList(
            "localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
            "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"));

    // uBlock / AdGuard options that still mean "block the whole domain" at the DNS level.
    private static final Set<String> SAFE_OPTIONS = new HashSet<>(Arrays.asList(
            "important", "all", "doc", "document"));

    private Domains() {}

    /** 64-bit FNV-1a over s[from..]: a whole domain or one of its parent suffixes. */
    static long hash(String s, int from) {
        long h = 0xcbf29ce484222325L;
        for (int i = from, n = s.length(); i < n; i++) {
            h ^= s.charAt(i);
            h *= 0x100000001b3L;
        }
        return h;
    }

    /** Lower-cased domain, or null if this is not a usable domain name. */
    static String normalize(String d) {
        if (d == null) return null;
        d = d.trim().toLowerCase(Locale.ROOT);
        while (d.endsWith(".")) d = d.substring(0, d.length() - 1);
        if (d.startsWith("*.")) d = d.substring(2);
        int n = d.length();
        if (n < 3 || n > 253 || d.indexOf('.') < 0) return null;
        if (d.charAt(0) == '.' || d.charAt(0) == '-' || d.contains("..")) return null;
        boolean allNumeric = true;
        for (int i = 0; i < n; i++) {
            char c = d.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
            if (!ok) return null;
            if (c != '.' && (c < '0' || c > '9')) allNumeric = false;
        }
        if (allNumeric) return null; // an IPv4 address, never a query name
        return IGNORED.contains(d) ? null : d;
    }

    private static boolean isAddress(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || c == '.' || c == ':' || (c >= 'a' && c <= 'f'))) return false;
        }
        return s.indexOf('.') >= 0 || s.indexOf(':') >= 0;
    }

    /**
     * Parses one line of a filter list. Understands hosts files ("0.0.0.0 ads.example.com"),
     * plain domain lists, and uBlock/AdGuard network rules ("||ads.example.com^", "@@||ok.com^").
     * Rules that only make sense inside a browser (paths, cosmetic rules, most options) are skipped.
     */
    static int parseRule(String raw, String[] out) {
        String s = raw.trim();
        if (s.isEmpty()) return NONE;
        char c0 = s.charAt(0);
        if (c0 == '#' || c0 == '!' || c0 == '[' || c0 == '/') return NONE;

        int type = BLOCK;
        if (s.startsWith("@@")) {
            type = ALLOW;
            s = s.substring(2);
        }
        if (s.startsWith("||")) {
            int caret = s.indexOf('^');
            if (caret < 0) return NONE;
            String rest = s.substring(caret + 1);
            if (rest.startsWith("|")) rest = rest.substring(1);
            if (!rest.isEmpty()) {
                if (!rest.startsWith("$")) return NONE;
                for (String opt : rest.substring(1).split(",")) {
                    if (!SAFE_OPTIONS.contains(opt.trim())) return NONE;
                }
            }
            String d = normalize(s.substring(2, caret));
            if (d == null) return NONE;
            out[0] = d;
            return type;
        }
        if (type == ALLOW) return NONE; // other exception forms are browser-only

        // "host  # note" is a comment; "site.com##.banner" is a uBlock cosmetic rule and must not
        // turn into "block site.com".
        int hash = s.indexOf('#');
        if (hash > 0) {
            char before = s.charAt(hash - 1);
            if (before != ' ' && before != '\t') return NONE;
            s = s.substring(0, hash).trim();
        }
        if (s.indexOf('/') >= 0 || s.indexOf('$') >= 0 || s.indexOf('^') >= 0) return NONE;

        String candidate;
        int space = indexOfSpace(s);
        if (space < 0) {
            candidate = s;
        } else {
            String first = s.substring(0, space);
            if (!isAddress(first)) return NONE;
            String rest = s.substring(space).trim();
            int next = indexOfSpace(rest);
            candidate = next < 0 ? rest : rest.substring(0, next);
        }
        String d = normalize(candidate);
        if (d == null) return NONE;
        out[0] = d;
        return BLOCK;
    }

    private static int indexOfSpace(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t') return i;
        }
        return -1;
    }

    /** Best-effort "site" of a domain: ads.cdn.example.co.uk -> example.co.uk. */
    static String parent(String d) {
        String[] p = d.split("\\.");
        if (p.length <= 2) return d;
        String sld = p[p.length - 2], tld = p[p.length - 1];
        boolean ccSecondLevel = tld.length() == 2 && Arrays.asList(
                "co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "gen", "firm", "ind").contains(sld);
        int keep = ccSecondLevel ? 3 : 2;
        if (p.length <= keep) return d;
        StringBuilder sb = new StringBuilder();
        for (int i = p.length - keep; i < p.length; i++) {
            if (sb.length() > 0) sb.append('.');
            sb.append(p[i]);
        }
        return sb.toString();
    }
}
