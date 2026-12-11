package tv.hush;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.res.ColorStateList;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class Ui {
    private static final int DIALOG = R.style.HushDialog;

    /** Dialog callbacks. */
    interface OnPick { void pick(int which); }
    interface OnText { void text(String value); }

    private Ui() {}

    static String num(long n) {
        return String.format(Locale.US, "%,d", n);
    }

    static String clock(long t) {
        return new SimpleDateFormat("HH:mm", Locale.getDefault()).format(new Date(t));
    }

    static String ago(long t) {
        if (t <= 0) return "never";
        long s = (System.currentTimeMillis() - t) / 1000;
        if (s < 60) return "just now";
        if (s < 3600) return (s / 60) + " min ago";
        if (s < 86_400) return (s / 3600) + " h ago";
        long d = s / 86_400;
        return d == 1 ? "yesterday" : d + " days ago";
    }

    static int dp(Context c, int v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }

    static void toast(Context c, String msg) {
        Toast.makeText(c, msg, Toast.LENGTH_LONG).show();
    }

    static Button button(Activity a, String text, View.OnClickListener l) {
        Button b = new Button(a, null, 0, R.style.HushButton);
        b.setText(text);
        b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(dp(a, 12));
        b.setLayoutParams(lp);
        return b;
    }

    static void choose(Activity a, String title, String[] items, int checked, OnPick pick) {
        new AlertDialog.Builder(a, DIALOG)
                .setTitle(title)
                .setSingleChoiceItems(items, checked, (d, which) -> {
                    d.dismiss();
                    pick.pick(which);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    static void menu(Activity a, String title, String[] items, OnPick pick) {
        new AlertDialog.Builder(a, DIALOG)
                .setTitle(title)
                .setItems(items, (d, which) -> pick.pick(which))
                .setNegativeButton("Cancel", null)
                .show();
    }

    static void confirm(Activity a, String title, String message, String ok, Runnable r) {
        new AlertDialog.Builder(a, DIALOG)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(ok, (d, w) -> r.run())
                .setNegativeButton("Cancel", null)
                .show();
    }

    static void input(Activity a, String title, String hint, OnText ok) {
        EditText e = new EditText(a);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        e.setImeOptions(EditorInfo.IME_ACTION_DONE);
        int pad = dp(a, 20);
        LinearLayout box = new LinearLayout(a);
        box.setPadding(pad, pad / 2, pad, 0);
        box.addView(e, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        AlertDialog d = new AlertDialog.Builder(a, DIALOG)
                .setTitle(title)
                .setView(box)
                .setPositiveButton("OK", (dlg, w) -> ok.text(e.getText().toString().trim()))
                .setNegativeButton("Cancel", null)
                .create();
        e.setOnEditorActionListener((v, id, ev) -> {
            if (id == EditorInfo.IME_ACTION_DONE) {
                d.dismiss();
                ok.text(e.getText().toString().trim());
                return true;
            }
            return false;
        });
        d.show();
    }
}

/** Adding and removing your own rules ("My rules"). */
final class Rules {
    private Rules() {}

    static void allow(Context c, String d) {
        set(c, d, Prefs.ALLOW, Prefs.BLOCK);
    }

    static void block(Context c, String d) {
        set(c, d, Prefs.BLOCK, Prefs.ALLOW);
    }

    private static void set(Context c, String d, String addTo, String removeFrom) {
        Set<String> add = Prefs.rules(c, addTo), rem = Prefs.rules(c, removeFrom);
        add.add(d);
        rem.remove(d);
        Prefs.setRules(c, addTo, add);
        Prefs.setRules(c, removeFrom, rem);
        FilterStore.rulesChanged(c);
    }

    static void remove(Context c, String d) {
        Set<String> a = Prefs.rules(c, Prefs.ALLOW), b = Prefs.rules(c, Prefs.BLOCK);
        a.remove(d);
        b.remove(d);
        Prefs.setRules(c, Prefs.ALLOW, a);
        Prefs.setRules(c, Prefs.BLOCK, b);
        FilterStore.rulesChanged(c);
    }
}

/** Two-line rows for the TV lists. */
final class RowAdapter extends BaseAdapter {
    static final class Row {
        final String title, sub;
        final int color, dot; // dot 0 = no indicator
        final Object tag;
        boolean clickable = true;

        Row(String title, String sub, int color, int dot, Object tag) {
            this.title = title;
            this.sub = sub;
            this.color = color;
            this.dot = dot;
            this.tag = tag;
        }
    }

    private final LayoutInflater inflater;
    private List<Row> rows = new ArrayList<>();

    RowAdapter(Context c) {
        inflater = LayoutInflater.from(c);
    }

    void set(List<Row> r) {
        rows = r;
        notifyDataSetChanged();
    }

    Row row(int i) {
        return rows.get(i);
    }

    @Override public int getCount() { return rows.size(); }
    @Override public Object getItem(int i) { return rows.get(i); }
    @Override public long getItemId(int i) { return i; }
    @Override public boolean isEnabled(int i) { return rows.get(i).clickable; }
    @Override public boolean areAllItemsEnabled() { return false; }

    @Override
    public View getView(int i, View v, ViewGroup parent) {
        if (v == null) v = inflater.inflate(R.layout.row, parent, false);
        Row r = rows.get(i);
        TextView t = v.findViewById(R.id.row_title), s = v.findViewById(R.id.row_sub);
        View dot = v.findViewById(R.id.row_dot);
        dot.setVisibility(r.dot == 0 ? View.INVISIBLE : View.VISIBLE);
        if (r.dot != 0) dot.setBackgroundTintList(ColorStateList.valueOf(r.dot));
        t.setText(r.title);
        t.setTextColor(r.color);
        s.setText(r.sub);
        s.setVisibility(r.sub == null || r.sub.isEmpty() ? View.GONE : View.VISIBLE);
        return v;
    }
}
