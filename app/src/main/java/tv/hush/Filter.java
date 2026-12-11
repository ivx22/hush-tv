package tv.hush;

import android.content.Context;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * An immutable snapshot of everything that decides a lookup. Precedence, as in uBlock:
 * your allow rules, then your block rules, then list exceptions (@@), then list blocks.
 * A rule for example.com also covers every subdomain of it.
 */
final class Filter {
    static final int ALLOWED = 0, ALLOWED_RULE = 1, BLOCKED_LIST = 2, BLOCKED_RULE = 3;

    /** Never blocked: Android needs these to decide the network works and to keep time. */
    static final List<String> BUILT_IN_ALLOW = Collections.unmodifiableList(Arrays.asList(
            "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com",
            "time.android.com", "android.clients.google.com", "play.googleapis.com"));

    static final Filter EMPTY = new Filter(DomainSet.EMPTY, DomainSet.EMPTY,
            Collections.emptySet(), Collections.emptySet());

    final DomainSet listBlock, listAllow;
    final Set<String> myBlock, myAllow;
    private final DomainSet myBlockH, myAllowH;

    Filter(DomainSet listBlock, DomainSet listAllow, Set<String> myBlock, Set<String> myAllow) {
        this.listBlock = listBlock;
        this.listAllow = listAllow;
        this.myBlock = Collections.unmodifiableSet(new HashSet<>(myBlock));
        this.myAllow = Collections.unmodifiableSet(new HashSet<>(myAllow));
        Set<String> allow = new HashSet<>(myAllow);
        allow.addAll(BUILT_IN_ALLOW);
        this.myAllowH = DomainSet.of(allow);
        this.myBlockH = DomainSet.of(myBlock);
    }

    Filter withRules(Set<String> block, Set<String> allow) {
        return new Filter(listBlock, listAllow, block, allow);
    }

    int check(String domain) {
        if (domain.isEmpty()) return ALLOWED;
        if (matches(myAllowH, domain)) return ALLOWED_RULE;
        if (matches(myBlockH, domain)) return BLOCKED_RULE;
        if (matches(listAllow, domain)) return ALLOWED;
        if (matches(listBlock, domain)) return BLOCKED_LIST;
        return ALLOWED;
    }

    static boolean isBlocked(int verdict) {
        return verdict == BLOCKED_LIST || verdict == BLOCKED_RULE;
    }

    /** Checks a.b.example.com, b.example.com and example.com (never the bare TLD). */
    private static boolean matches(DomainSet set, String d) {
        if (set.size() == 0) return false;
        int from = 0;
        while (true) {
            int dot = d.indexOf('.', from);
            if (dot < 0) return false; // only the TLD is left
            if (set.contains(Domains.hash(d, from))) return true;
            from = dot + 1;
        }
    }
}

/** Holds the live filter; rebuilt in the background whenever lists or rules change. */
final class FilterStore {
    static volatile Filter current = Filter.EMPTY;
    private static volatile boolean loaded;
    private static final ExecutorService BG = Executors.newSingleThreadExecutor();

    private FilterStore() {}

    static void ensureLoaded(Context c) {
        if (!loaded) reloadAsync(c);
    }

    static void reloadAsync(Context c) {
        Context app = c.getApplicationContext();
        BG.execute(() -> reload(app));
    }

    /** Your rules changed: swap them in without re-reading the lists. */
    static void rulesChanged(Context c) {
        Context app = c.getApplicationContext();
        BG.execute(() -> current = current.withRules(
                Prefs.rules(app, Prefs.BLOCK), Prefs.rules(app, Prefs.ALLOW)));
    }

    static synchronized void reload(Context c) {
        LongList block = new LongList(1 << 18), allow = new LongList(256);
        for (FilterList fl : ListManager.snapshot(c)) {
            if (!fl.enabled) continue;
            try {
                block.addAll(DomainSet.read(ListManager.blockFile(c, fl.id)));
                allow.addAll(DomainSet.read(ListManager.allowFile(c, fl.id)));
            } catch (Exception ignored) {
                // A missing or unreadable list just doesn't contribute.
            }
        }
        current = new Filter(
                new DomainSet(DomainSet.sortUnique(block.a, block.n)),
                new DomainSet(DomainSet.sortUnique(allow.a, allow.n)),
                Prefs.rules(c, Prefs.BLOCK), Prefs.rules(c, Prefs.ALLOW));
        loaded = true;
    }

    static boolean filesExist(Context c, String id) {
        File f = ListManager.blockFile(c, id);
        return f.exists() && f.length() > 0;
    }
}
