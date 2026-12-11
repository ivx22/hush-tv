package tv.hush;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Filter lists: turn lists on/off, update them to the latest version, add your own. */
public class ListsActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };
    private RowAdapter adapter;
    private TextView status;
    private String lastSignature = "";

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setContentView(R.layout.activity_screen);
        ((TextView) findViewById(R.id.title)).setText("Filter lists");
        ((TextView) findViewById(R.id.subtitle)).setText(
                "Like uBlock's filter lists. Select a list to turn it on or off, or update it. "
                        + "Update all checks every list for a newer version and only downloads what changed.");
        status = findViewById(R.id.status);

        LinearLayout bar = findViewById(R.id.toolbar);
        bar.addView(Ui.button(this, "Update all to latest", v -> start(false)));
        bar.addView(Ui.button(this, "Force re-download all", v -> start(true)));
        bar.addView(Ui.button(this, "Add a list by URL", v -> Ui.input(this, "Filter list URL",
                "https://example.com/blocklist.txt", url -> {
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        Ui.toast(this, "That doesn't look like a web address.");
                        return;
                    }
                    ListManager.addCustom(this, url);
                    Ui.toast(this, "Added. Downloading it now…");
                })));

        ListView list = findViewById(R.id.list);
        adapter = new RowAdapter(this);
        list.setAdapter(adapter);
        list.setOnItemClickListener((p, v, pos, id) -> pick((FilterList) adapter.row(pos).tag));
    }

    private void start(boolean force) {
        if (!ListManager.updateAllAsync(this, force)) Ui.toast(this, "An update is already running.");
    }

    private void pick(FilterList f) {
        List<String> items = new ArrayList<>();
        items.add(f.enabled ? "Turn off" : "Turn on");
        items.add("Update this list now");
        if (!f.builtin) items.add("Remove this list");
        Ui.menu(this, f.name, items.toArray(new String[0]), i -> {
            if (i == 0) {
                ListManager.setEnabled(this, f.id, !f.enabled);
            } else if (i == 1) {
                if (ListManager.updating) Ui.toast(this, "An update is already running.");
                else ListManager.updateOneAsync(this, f.id, false);
            } else {
                Ui.confirm(this, "Remove " + f.name + "?", f.url, "Remove", () -> ListManager.remove(this, f.id));
            }
            refresh();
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

    private void refresh() {
        String s = ListManager.status;
        status.setText(ListManager.updating ? s : (s.isEmpty() ? "Last full check: " + Ui.ago(Prefs.lastUpdateAll(this)) : s));

        List<FilterList> lists = ListManager.snapshot(this);
        StringBuilder sig = new StringBuilder();
        List<RowAdapter.Row> rows = new ArrayList<>();
        int text = getColor(R.color.text), muted = getColor(R.color.muted);
        int green = getColor(R.color.green), red = getColor(R.color.red);
        for (FilterList f : lists) {
            String state;
            if (f.lastError != null && f.lastUpdated == 0) state = "Download failed: " + f.lastError;
            else if (f.lastUpdated == 0) state = f.enabled ? "Waiting to download" : "Off";
            else {
                state = (f.enabled ? "On" : "Off") + " · " + Ui.num(f.domains) + " domains"
                        + (f.allows > 0 ? " + " + Ui.num(f.allows) + " exceptions" : "")
                        + " · version from " + Ui.ago(f.lastUpdated)
                        + " · checked " + Ui.ago(f.lastChecked);
                if (f.lastError != null) state += "\nLast update failed (" + f.lastError + "), using the previous copy";
            }
            boolean good = f.enabled && !(f.lastError != null && f.lastUpdated == 0);
            rows.add(new RowAdapter.Row(f.name, f.description + "\n" + state,
                    f.enabled ? text : muted, good ? green : red, f));
            sig.append(f.name).append(f.enabled).append(state).append('|');
        }
        if (!sig.toString().equals(lastSignature)) {
            lastSignature = sig.toString();
            adapter.set(rows);
        }
    }
}
