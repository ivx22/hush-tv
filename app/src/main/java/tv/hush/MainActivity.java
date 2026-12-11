package tv.hush;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.res.ColorStateList;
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

    private View light;
    private TextView status, detail, statBlocked, statPercent, statRules, updateStatus, warning, topDomains, topApps;
    private Button pause, power, update;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setContentView(R.layout.activity_main);
        light = findViewById(R.id.status_light);
        status = findViewById(R.id.status);
        detail = findViewById(R.id.status_detail);
        statBlocked = findViewById(R.id.stat_blocked);
        statPercent = findViewById(R.id.stat_percent);
        statRules = findViewById(R.id.stat_rules);
        updateStatus = findViewById(R.id.update_status);
        warning = findViewById(R.id.warning);
        topDomains = findViewById(R.id.top_domains);
        topApps = findViewById(R.id.top_apps);
        pause = findViewById(R.id.btn_pause);
        power = findViewById(R.id.btn_power);
        update = findViewById(R.id.btn_update);

        pause.setOnClickListener(v -> {
            Prefs.setFiltering(this, !Prefs.filtering(this));
            refresh();
        });
        power.setOnClickListener(v -> {
            if (HushVpnService.isRunning()) {
                startService(new Intent(this, HushVpnService.class).setAction(HushVpnService.ACTION_STOP));
            } else {
                startProtection();
            }
            handler.postDelayed(this::refresh, 500);
        });
        findViewById(R.id.btn_log).setOnClickListener(v -> startActivity(new Intent(this, LogActivity.class)));
        findViewById(R.id.btn_lists).setOnClickListener(v -> startActivity(new Intent(this, ListsActivity.class)));
        findViewById(R.id.btn_rules).setOnClickListener(v -> startActivity(new Intent(this, RulesActivity.class)));
        update.setOnClickListener(v -> {
            if (!ListManager.updateAllAsync(this, false)) Ui.toast(this, "An update is already running.");
            refresh();
        });
        findViewById(R.id.btn_settings).setOnClickListener(v -> settings());

        FilterStore.ensureLoaded(this);
        if (!ListManager.anyDownloaded(this)) ListManager.updateAllAsync(this, false);
        handleIntent(getIntent());
        refresh();
        power.requestFocus();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    /** `am start -n tv.hush.blocker/tv.hush.MainActivity --ez autostart true` turns protection on. */
    private void handleIntent(Intent i) {
        if (i != null && i.getBooleanExtra("autostart", false) && !HushVpnService.isRunning()) startProtection();
    }

    private void settings() {
        Upstream up = Upstream.byId(Prefs.upstream(this));
        Ui.menu(this, "Settings", new String[]{
                "DNS provider:  " + up.shortName,
                "Update lists automatically:  " + AUTO_NAMES[autoIndex()],
                "Stop apps bypassing Hush:  " + (Prefs.bypassProtection(this) ? "On" : "Off")}, i -> {
            if (i == 2) {
                Ui.choose(this, "Catch lookups apps send straight to Google, Cloudflare and other public DNS",
                        new String[]{"On (recommended)", "Off"}, Prefs.bypassProtection(this) ? 0 : 1, k -> {
                            Prefs.setBypassProtection(this, k == 0);
                            HushVpnService.restart(this);
                        });
            } else if (i == 0) {
                String[] names = new String[Upstream.ALL.length];
                for (int k = 0; k < names.length; k++) names[k] = Upstream.ALL[k].name;
                Ui.choose(this, "Send allowed lookups to (encrypted)", names,
                        Upstream.indexOf(Prefs.upstream(this)), k -> Prefs.setUpstream(this, Upstream.ALL[k].id));
            } else {
                Ui.choose(this, "Update filter lists automatically", AUTO_NAMES, autoIndex(),
                        k -> Prefs.setAutoUpdateHours(this, AUTO_HOURS[k]));
            }
        });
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
        String dns = Upstream.byId(Prefs.upstream(this)).shortName;
        int color;
        if (!running) {
            color = getColor(R.color.red);
            status.setText("Off");
            detail.setText("Ads and trackers are not being blocked.\nTurn on to start filtering.");
            pause.setVisibility(View.GONE);
            power.setText("Turn on");
        } else if (!filtering) {
            color = getColor(R.color.amber);
            status.setText("Paused");
            detail.setText("Nothing is blocked right now.\nLookups stay encrypted via " + dns + ".");
            pause.setVisibility(View.VISIBLE);
            pause.setText("Resume");
            power.setText("Turn off");
        } else {
            color = getColor(R.color.green);
            status.setText("Protected");
            detail.setText("Blocking ads and trackers in every app.\nLookups encrypted via " + dns + ".");
            pause.setVisibility(View.VISIBLE);
            pause.setText("Pause");
            power.setText("Turn off");
        }
        light.setBackgroundTintList(ColorStateList.valueOf(color));
        if (!pause.isShown() && getCurrentFocus() == null) power.requestFocus();

        long q = QueryLog.totalQueries(this), b = QueryLog.totalBlocked(this);
        statBlocked.setText(Ui.num(b));
        statPercent.setText(q == 0 ? "–" : String.format(Locale.US, "%.1f%%", 100.0 * b / q));
        statRules.setText(Ui.num(FilterStore.current.listBlock.size()));

        update.setText(ListManager.updating ? "Updating…" : "Update lists");
        boolean justChecked = System.currentTimeMillis() - Prefs.lastUpdateAll(this) < 120_000;
        if (ListManager.updating || (justChecked && !ListManager.status.isEmpty())) {
            updateStatus.setText(ListManager.status);
        } else {
            int on = 0;
            for (FilterList f : ListManager.snapshot(this)) if (f.enabled) on++;
            updateStatus.setText(on + " filter lists · checked " + Ui.ago(Prefs.lastUpdateAll(this))
                    + " · auto-update " + AUTO_NAMES[autoIndex()].toLowerCase(Locale.ROOT));
        }

        String warn = privateDnsWarning();
        warning.setVisibility(warn == null ? View.GONE : View.VISIBLE);
        warning.setText(warn);

        topDomains.setText(format(QueryLog.top(false, 3)));
        topApps.setText(format(QueryLog.top(true, 3)));
    }

    private static String format(List<Map.Entry<String, Integer>> l) {
        if (l.isEmpty()) return "–";
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Integer> e : l) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(e.getKey()).append("   ").append(Ui.num(e.getValue()));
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
                return "Private DNS is set to " + lp.getPrivateDnsServerName() + ", which bypasses Hush. "
                        + "Turn it off in Settings › Network & Internet › Private DNS.";
            }
        } catch (RuntimeException ignored) {
        }
        return null;
    }
}
