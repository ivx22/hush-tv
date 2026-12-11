package tv.hush;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Live log of every lookup, like uBlock's logger. Select a line to allow or block it. */
public class LogActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh(false);
            handler.postDelayed(this, 1500);
        }
    };
    private final SimpleDateFormat time = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
    private RowAdapter adapter;
    private ListView list;
    private TextView status;
    private Button filterButton;
    private boolean blockedOnly;
    private long shownVersion = -1;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setContentView(R.layout.activity_screen);
        ((TextView) findViewById(R.id.title)).setText("Live log");
        ((TextView) findViewById(R.id.subtitle)).setText(
                "Every lookup on this TV, newest first. Select a line to allow or block that domain. "
                        + "The log pauses while you browse it.");
        status = findViewById(R.id.status);

        LinearLayout bar = findViewById(R.id.toolbar);
        filterButton = Ui.button(this, "Showing: everything", v -> {
            blockedOnly = !blockedOnly;
            filterButton.setText(blockedOnly ? "Showing: blocked only" : "Showing: everything");
            refresh(true);
        });
        bar.addView(filterButton);
        bar.addView(Ui.button(this, "Clear log", v -> {
            QueryLog.clear();
            refresh(true);
        }));

        list = findViewById(R.id.list);
        adapter = new RowAdapter(this);
        list.setAdapter(adapter);
        list.setOnItemClickListener((p, v, pos, id) -> pick((QueryLog.Entry) adapter.row(pos).tag));
    }

    private void pick(QueryLog.Entry e) {
        String d = e.domain, parent = Domains.parent(d);
        Set<String> allow = Prefs.rules(this, Prefs.ALLOW), block = Prefs.rules(this, Prefs.BLOCK);
        List<String> items = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();
        if (Filter.isBlocked(e.verdict)) {
            items.add("Allow " + d);
            actions.add(() -> Rules.allow(this, d));
            if (!parent.equals(d)) {
                items.add("Allow all of " + parent);
                actions.add(() -> Rules.allow(this, parent));
            }
        } else {
            items.add("Block " + d);
            actions.add(() -> Rules.block(this, d));
            if (!parent.equals(d)) {
                items.add("Block all of " + parent);
                actions.add(() -> Rules.block(this, parent));
            }
        }
        for (String r : new String[]{d, parent}) {
            if (allow.contains(r) || block.contains(r)) {
                items.add("Remove my rule for " + r);
                actions.add(() -> Rules.remove(this, r));
            }
        }
        Ui.menu(this, d + "  (" + e.app + ")", items.toArray(new String[0]), i -> {
            actions.get(i).run();
            Ui.toast(this, "Saved. Apps may keep the old answer for up to a minute.");
        });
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

    private void refresh(boolean force) {
        boolean browsing = list.hasFocus() && !force;
        if (!HushVpnService.isRunning()) status.setText("Protection is not running, so nothing is being logged.");
        else if (browsing) status.setText("Paused while you browse. Move up to the buttons to resume.");
        else status.setText("Live");
        if (browsing || (!force && QueryLog.version == shownVersion)) return;
        shownVersion = QueryLog.version;

        int red = getColor(R.color.red), green = getColor(R.color.green), text = getColor(R.color.text);
        List<RowAdapter.Row> rows = new ArrayList<>();
        for (QueryLog.Entry e : QueryLog.snapshot(blockedOnly, 400)) {
            String title, why;
            int color;
            switch (e.verdict) {
                case Filter.BLOCKED_LIST: title = "BLOCKED   " + e.domain; why = "blocked by a filter list"; color = red; break;
                case Filter.BLOCKED_RULE: title = "BLOCKED   " + e.domain; why = "blocked by your rule"; color = red; break;
                case Filter.ALLOWED_RULE: title = "ALLOWED   " + e.domain; why = "allowed by your rule"; color = green; break;
                default: title = e.domain; why = e.ms + " ms"; color = text; break;
            }
            rows.add(new RowAdapter.Row(title,
                    time.format(new Date(e.time)) + "  ·  " + e.app + "  ·  " + Dns.typeName(e.qtype) + "  ·  " + why,
                    color, e));
        }
        adapter.set(rows);
    }
}
