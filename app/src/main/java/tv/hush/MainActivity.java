package tv.hush;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

import java.util.List;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1;
    private static final int[] AUTO_HOURS = {0, 12, 24, 168};
    private static final String[] AUTO_NAMES = {"Off", "Every 12 hours", "Daily", "Weekly"};

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    private TextView status, statusDetail, statQueries, statBlocked, statPercent, statRules;
    private TextView updateStatus, warning, topDomains, topApps;
    private Button toggle, update, dns, auto;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setContentView(R.layout.activity_main);
        status = findViewById(R.id.status);
        statusDetail = findViewById(R.id.status_detail);
        statQueries = findViewById(R.id.stat_queries);
        statBlocked = findViewById(R.id.stat_blocked);
        statPercent = findViewById(R.id.stat_percent);
        statRules = findViewById(R.id.stat_rules);
        updateStatus = findViewById(R.id.update_status);
        warning = findViewById(R.id.warning);
        topDomains = findViewById(R.id.top_domains);
        topApps = findViewById(R.id.top_apps);
        toggle = findViewById(R.id.btn_toggle);
        update = findViewById(R.id.btn_update);
        dns = findViewById(R.id.btn_dns);
        auto = findViewById(R.id.btn_auto);

        toggle.setOnClickListener(v -> {
            if (!HushVpnService.isRunning()) {
                startProtection();
                refresh();
                return;
            }
            boolean on = Prefs.filtering(this);
            Ui.menu(this, "Protection", new String[]{
                    on ? "Pause blocking (keep encrypted DNS)" : "Resume blocking",
                    "Turn Hush off completely"}, i -> {
                if (i == 0) Prefs.setFiltering(this, !on);
                else startService(new android.content.Intent(this, HushVpnService.class)
                        .setAction(HushVpnService.ACTION_STOP));
                refresh();
            });
        });
        findViewById(R.id.btn_log).setOnClickListener(v -> startActivity(new Intent(this, LogActivity.class)));
        findViewById(R.id.btn_lists).setOnClickListener(v -> startActivity(new Intent(this, ListsActivity.class)));
        findViewById(R.id.btn_rules).setOnClickListener(v -> startActivity(new Intent(this, RulesActivity.class)));
        update.setOnClickListener(v -> {
            if (!ListManager.updateAllAsync(this, false)) Ui.toast(this, "An update is already running.");
            refresh();
        });
        dns.setOnClickListener(v -> Ui.choose(this, "Send allowed lookups to (encrypted)",
                names(), Upstream.indexOf(Prefs.upstream(this)), i -> {
                    Prefs.setUpstream(this, Upstream.ALL[i].id);
                    refresh();
                }));
        auto.setOnClickListener(v -> Ui.choose(this, "Update filter lists automatically",
                AUTO_NAMES, autoIndex(), i -> {
                    Prefs.setAutoUpdateHours(this, AUTO_HOURS[i]);
                    refresh();
                }));

        FilterStore.ensureLoaded(this);
        if (!ListManager.anyDownloaded(this)) ListManager.updateAllAsync(this, false);
        handleIntent(getIntent());
        toggle.requestFocus();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    /** `am start -n tv.hush.blocker/tv.hush.MainActivity --ez autostart true` starts protection. */
    private void handleIntent(Intent i) {
        if (i != null && i.getBooleanExtra("autostart", false) && !HushVpnService.isRunning()) startProtection();
    }

    private static String[] names() {
        String[] n = new String[Upstream.ALL.length];
        for (int i = 0; i < n.length; i++) n[i] = Upstream.ALL[i].name;
        return n;
    }

    private int autoIndex() {
        int h = Prefs.autoUpdateHours(this);
        for (int i = 0; i < AUTO_HOURS.length; i++) if (AUTO_HOURS[i] == h) return i;
        return 2;
    }

    private void startProtection() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            try {
                startActivityForResult(consent, REQ_VPN);
            } catch (ActivityNotFoundException e) {
                // Many TVs ship without the VPN consent screen.
                Ui.toast(this, "This TV has no VPN permission screen. Grant it once from a computer:\n"
                        + "adb shell appops set " + getPackageName() + " ACTIVATE_VPN allow");
            }
            return;
        }
        Prefs.setFiltering(this, true);
        HushVpnService.start(this);
    }

    @Override
    protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        if (req == REQ_VPN && result == RESULT_OK) startProtection();
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(tick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(tick);
    }

    private void refresh() {
        boolean running = HushVpnService.isRunning(), filtering = Prefs.filtering(this);
        Upstream up = Upstream.byId(Prefs.upstream(this));
        if (!running) {
            status.setText("Not running");
            status.setTextColor(getColor(R.color.red));
            statusDetail.setText("Press Start protection to block ads and trackers on this TV.");
            toggle.setText("Start protection");
        } else if (!filtering) {
            status.setText("Paused");
            status.setTextColor(getColor(R.color.amber));
            statusDetail.setText("Nothing is blocked right now. Lookups still go out encrypted via " + up.shortName + ".");
            toggle.setText("Resume or turn off…");
        } else {
            status.setText("Protection on");
            status.setTextColor(getColor(R.color.green));
            statusDetail.setText("Filtering every app on this TV. Allowed lookups go out encrypted via " + up.shortName + ".");
            toggle.setText("Pause or turn off…");
        }

        long q = QueryLog.totalQueries(this), b = QueryLog.totalBlocked(this);
        statQueries.setText(Ui.num(q));
        statBlocked.setText(Ui.num(b));
        statPercent.setText(q == 0 ? "–" : String.format(Locale.US, "%.1f%%", 100.0 * b / q));
        statRules.setText(Ui.num(FilterStore.current.listBlock.size()));

        dns.setText("DNS: " + up.shortName);
        auto.setText("Auto-update: " + AUTO_NAMES[autoIndex()]);
        update.setText(ListManager.updating ? "Updating…" : "Update lists now");

        int on = 0;
        for (FilterList f : ListManager.snapshot(this)) if (f.enabled) on++;
        String summary = on + " lists on · last checked " + Ui.ago(Prefs.lastUpdateAll(this))
                + (Prefs.autoUpdateHours(this) > 0 ? " · next check automatic" : " · automatic updates off");
        String s = ListManager.status;
        updateStatus.setText(ListManager.updating ? s : (s.isEmpty() ? summary : summary + "\n" + s));

        String warn = privateDnsWarning();
        warning.setVisibility(warn == null ? View.GONE : View.VISIBLE);
        warning.setText(warn);

        topDomains.setText(format(QueryLog.top(false, 6), "Nothing blocked yet."));
        topApps.setText(format(QueryLog.top(true, 6), "Nothing blocked yet."));
    }

    private static String format(List<Map.Entry<String, Integer>> l, String empty) {
        if (l.isEmpty()) return empty;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Integer> e : l) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(Ui.num(e.getValue())).append("   ").append(e.getKey());
        }
        return sb.toString();
    }

    /** "Private DNS: hostname" sends lookups around Hush entirely, so say so. */
    private String privateDnsWarning() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            Network n = cm.getActiveNetwork();
            LinkProperties lp = n == null ? null : cm.getLinkProperties(n);
            if (lp != null && lp.getPrivateDnsServerName() != null) {
                return "⚠ Private DNS is set to " + lp.getPrivateDnsServerName() + ", which bypasses Hush. "
                        + "Turn it off: Settings › Network & Internet › Private DNS › Off.";
            }
        } catch (RuntimeException ignored) {
        }
        return null;
    }
}
