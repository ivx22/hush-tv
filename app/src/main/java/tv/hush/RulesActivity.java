package tv.hush;

import android.app.Activity;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** "My rules": your own block and allow list. Allow always wins, as in uBlock. */
public class RulesActivity extends Activity {
    private RowAdapter adapter;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setContentView(R.layout.activity_screen);
        ((TextView) findViewById(R.id.title)).setText("My rules");
        ((TextView) findViewById(R.id.subtitle)).setText(
                "Your own rules beat every filter list, and Allow beats Block. A rule for example.com "
                        + "also covers its subdomains. Select a rule to remove it.");
        ((TextView) findViewById(R.id.status)).setText(
                "Tip: if an app stops playing, open the Live log, find what it was refused, and allow it.");

        LinearLayout bar = findViewById(R.id.toolbar);
        bar.addView(Ui.button(this, "Block a domain", v -> ask(true)));
        bar.addView(Ui.button(this, "Allow a domain", v -> ask(false)));

        ListView list = findViewById(R.id.list);
        adapter = new RowAdapter(this);
        list.setAdapter(adapter);
        list.setOnItemClickListener((p, v, pos, id) -> {
            String d = (String) adapter.row(pos).tag;
            Ui.confirm(this, "Remove the rule for " + d + "?", "Filter lists decide again for this domain.",
                    "Remove", () -> {
                        Rules.remove(this, d);
                        refresh();
                    });
        });
        refresh();
    }

    private void ask(boolean block) {
        Ui.input(this, block ? "Block which domain?" : "Allow which domain?", "ads.example.com", text -> {
            String d = Domains.normalize(text.replaceFirst("^https?://", "").replaceFirst("/.*$", ""));
            if (d == null) {
                Ui.toast(this, "\"" + text + "\" isn't a domain name.");
                return;
            }
            if (block) Rules.block(this, d);
            else Rules.allow(this, d);
            refresh();
        });
    }

    private void refresh() {
        int red = getColor(R.color.red), green = getColor(R.color.green);
        int text = getColor(R.color.text), muted = getColor(R.color.muted);
        List<RowAdapter.Row> rows = new ArrayList<>();
        for (String d : Prefs.rules(this, Prefs.BLOCK)) rows.add(new RowAdapter.Row(d, "Blocked", text, red, d));
        for (String d : Prefs.rules(this, Prefs.ALLOW)) rows.add(new RowAdapter.Row(d, "Allowed", text, green, d));
        if (rows.isEmpty()) {
            RowAdapter.Row r = new RowAdapter.Row("No rules yet", "Add one above, or from the Live log.", muted, 0, null);
            r.clickable = false;
            rows.add(r);
        }
        for (String d : Filter.BUILT_IN_ALLOW) {
            RowAdapter.Row r = new RowAdapter.Row(d, "Always allowed: Android needs it to check the connection", muted, green, null);
            r.clickable = false;
            rows.add(r);
        }
        adapter.set(rows);
    }
}
