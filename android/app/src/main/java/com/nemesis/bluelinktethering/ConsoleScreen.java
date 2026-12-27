package com.nemesis.bluelinktethering;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Console controls stay separate from the scrolling (up to 1,400 row) result list. */
final class ConsoleScreen {
    private static final int BG = 0xff0d1720, PANEL = 0xff162633, LINE = 0xff293b49;
    private static final int CONTENT = 0xfff2f7fb, MUTED = 0xffb1c5d4, ACCENT = 0xff66e1c9;
    private static final int WARNING = 0xffffce78, ERROR = 0xffff9995;
    private static final int FILL = ViewGroup.LayoutParams.MATCH_PARENT;
    private static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    final Activity activity;
    final Button close, capture, export, delete;
    final Spinner phase, history;
    final TextView hint, message, saved, counts;
    final ProgressBar progress;
    final ListView results;
    final String[] phases, hints;
    private final TextView empty;
    private final ResultAdapter adapter = new ResultAdapter();

    ConsoleScreen(Activity activity) {
        this.activity = activity;
        phases = activity.getResources().getStringArray(R.array.phases);
        hints = activity.getResources().getStringArray(R.array.hints);
        LinearLayout root = box(false);
        root.setBackgroundColor(BG);
        LinearLayout header = box(true);
        header.setPadding(dp(22), 0, dp(14), 0);
        TextView title = text(23, CONTENT, true);
        title.setText(R.string.screen_title);
        header.addView(title, weight());
        TextView version = text(15, ACCENT, true);
        version.setText(activity.getString(R.string.version, BuildConfig.VERSION_NAME));
        version.setPadding(0, 0, dp(20), 0);
        header.addView(version);
        close = button(R.string.close, false);
        header.addView(close, dp(84), dp(44));
        root.addView(header, FILL, dp(62));
        LinearLayout panes = box(true);
        root.addView(panes, new LinearLayout.LayoutParams(FILL, 0, 1));
        int width = activity.getResources().getConfiguration().screenWidthDp;
        int column = Math.min(398, Math.max(286, width * 34 / 100));
        ScrollView actions = new ScrollView(activity);
        actions.setBackgroundColor(PANEL);
        actions.setFillViewport(true);
        LinearLayout controls = box(false);
        controls.setPadding(dp(18), dp(16), dp(18), dp(16));
        actions.addView(controls);
        panes.addView(actions, dp(column), FILL);
        TextView label = text(16, MUTED, false);
        label.setText(R.string.capture_phase);
        controls.addView(label);
        phase = spinner(R.string.capture_phase);
        phase.setAdapter(choices(phases));
        controls.addView(phase, FILL, dp(54));
        hint = text(15, MUTED, false);
        hint.setMinLines(2);
        controls.addView(hint);
        capture = button(R.string.capture, true);
        controls.addView(capture, spaced(54, 10));
        progress = new ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setVisibility(View.INVISIBLE);
        controls.addView(progress, FILL, dp(10));
        message = text(16, CONTENT, true);
        message.setMinLines(2);
        message.setText(R.string.loading);
        controls.addView(message, new LinearLayout.LayoutParams(FILL, WRAP, 1));
        saved = text(15, MUTED, false);
        controls.addView(saved, spaced(30, 8));
        export = button(R.string.export, false);
        controls.addView(export, spaced(52, 4));

        LinearLayout details = box(false);
        details.setPadding(dp(16), dp(8), dp(16), 0);
        panes.addView(details, new LinearLayout.LayoutParams(0, FILL, 1));
        LinearLayout toolbar = box(true);
        history = spinner(R.string.history);
        toolbar.addView(history, weight());
        delete = button(R.string.delete, false);
        delete.setTextColor(ERROR);
        toolbar.addView(delete, dp(78), dp(46));
        details.addView(toolbar, FILL, dp(56));
        counts = text(15, MUTED, false);
        counts.setPadding(dp(8), dp(6), 0, dp(10));
        details.addView(counts);
        empty = text(18, MUTED, false);
        empty.setText(R.string.empty);
        empty.setGravity(Gravity.CENTER);
        details.addView(empty, new LinearLayout.LayoutParams(FILL, 0, 1));
        results = new ListView(activity);
        results.setDividerHeight(dp(2));
        results.setAdapter(adapter);
        results.setEmptyView(empty);
        details.addView(results, new LinearLayout.LayoutParams(FILL, 0, 1));
        activity.setContentView(root);
    }

    private int dp(int value) {
        return (int) (value * activity.getResources().getDisplayMetrics().density + 0.5f);
    }

    private static LinearLayout.LayoutParams weight() { return new LinearLayout.LayoutParams(0, FILL, 1); }

    private LinearLayout.LayoutParams spaced(int height, int marginTop) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(FILL, dp(height));
        params.topMargin = dp(marginTop);
        return params;
    }

    private LinearLayout box(boolean horizontal) {
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(horizontal ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        if (horizontal) box.setGravity(Gravity.CENTER_VERTICAL);
        return box;
    }

    private TextView text(int size, int color, boolean bold) {
        TextView view = new TextView(activity);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setGravity(Gravity.CENTER_VERTICAL);
        if (bold) view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    private GradientDrawable background(int color) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(8));
        return shape;
    }

    private Button button(int label, boolean primary) {
        Button b = new Button(activity);
        b.setAllCaps(false);
        b.setText(label);
        b.setTextSize(primary ? 20 : 17);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(primary ? BG : CONTENT);
        b.setPadding(dp(4), 0, dp(4), 0);
        StateListDrawable states = new StateListDrawable();
        states.addState(new int[]{android.R.attr.state_pressed}, background(primary ? 0xff45b49f : 0xff435e73));
        states.addState(new int[]{android.R.attr.state_focused}, background(primary ? 0xff7ff8e0 : 0xff365469));
        states.addState(new int[0], background(primary ? ACCENT : LINE));
        b.setBackground(states);
        return b;
    }

    private Spinner spinner(int label) {
        Spinner selector = new Spinner(activity, Spinner.MODE_DIALOG);
        selector.setPrompt(activity.getString(label));
        selector.setContentDescription(activity.getString(label));
        return selector;
    }

    private ArrayAdapter<String> choices(String[] labels) {
        return new ArrayAdapter<String>(activity, android.R.layout.simple_spinner_item, labels) {
            @Override public View getView(int position, View recycled, ViewGroup parent) {
                TextView value = text(18, CONTENT, true);
                value.setSingleLine();
                value.setEllipsize(TextUtils.TruncateAt.END);
                value.setText(getItem(position));
                return value;
            }

            @Override public View getDropDownView(int position, View recycled, ViewGroup parent) {
                TextView value = text(18, CONTENT, false);
                value.setPadding(dp(20), dp(14), dp(20), dp(14));
                value.setMinHeight(dp(56));
                value.setText(getItem(position));
                return value;
            }
        };
    }

    void setMessage(String value, boolean warning) {
        message.setTextColor(warning ? WARNING : CONTENT);
        message.setText(value);
    }

    void enable(boolean working, boolean ready, int size, boolean unsaved) {
        enabled(phase, ready && !working);
        enabled(capture, ready && !working && !unsaved && size < VisitStore.MAX_HISTORY);
        enabled(export, !working && size > 0);
        enabled(history, !working && size > 0);
        enabled(delete, ready && !working && size > 0 && !unsaved);
        enabled(close, !working);
        progress.setVisibility(working ? View.VISIBLE : View.INVISIBLE);
    }

    private static void enabled(View view, boolean on) {
        view.setEnabled(on);
        view.setAlpha(on ? 1f : 0.45f);
    }

    void history(List<Capture> captures, int selected) {
        String[] labels = new String[Math.max(1, captures.size())];
        labels[0] = activity.getString(R.string.no_records);
        boolean[] seen = new boolean[phases.length];
        int distinct = 0;
        for (int i = 0; i < captures.size(); i++) {
            Capture capture = captures.get(captures.size() - 1 - i);
            int index = capture.phaseIndex();
            if (!seen[index]) distinct++;
            seen[index] = true;
            labels[i] = activity.getString(R.string.capture_label, captures.size() - i, phases[index],
                    capture.generatedAt.substring(5, 19).replace('T', ' ') + " UTC");
        }
        saved.setText(activity.getString(R.string.history_count, captures.size(), VisitStore.MAX_HISTORY, distinct));
        history.setAdapter(choices(labels));
        history.setSelection(selected);
        display(captures.isEmpty() ? null : captures.get(captures.size() - 1 - selected));
    }

    void display(Capture capture) {
        adapter.rows.clear();
        int ok = 0, failed = 0, denied = 0, unsupported = 0, partial = 0;
        if (capture != null) {
            adapter.rows.addAll(capture.checks);
            // Present blockers first. Keep the original wire order in the report.
            Collections.sort(adapter.rows, new Comparator<Check>() {
                @Override public int compare(Check a, Check b) { return rank(a) - rank(b); }
            });
            for (Check item : adapter.rows) {
                if ("failed".equals(item.status)) failed++;
                else if ("permission_denied".equals(item.status)) denied++;
                else if ("unsupported".equals(item.status)) unsupported++;
                else if (item.limited()) partial++;
                else ok++;
            }
        }
        counts.setVisibility(capture == null ? View.GONE : View.VISIBLE);
        counts.setText(activity.getString(R.string.counts, ok, failed, denied, unsupported, partial));
        adapter.notifyDataSetChanged();
        results.setSelection(0);
    }

    private static int rank(Check item) {
        if (item.id.startsWith("collector_") || "host_guard".equals(item.id)) return 0;
        if ("permission_denied".equals(item.status) || "failed".equals(item.status)) return 1;
        if ("wireless".equals(item.id) || "netd_tether_feature".equals(item.id)
                || "korea_projection_cache".equals(item.id) || "active_network".equals(item.id)
                || "rel_stations_summary".equals(item.id) || "rel_leases_summary".equals(item.id)
                || "routes".equals(item.id) || "firewall".equals(item.id)) return 2;
        if (item.limited() || !"ok".equals(item.status)) return 3;
        return 4;
    }

    private final class ResultAdapter extends BaseAdapter {
        final List<Check> rows = new ArrayList<>();
        @Override public int getCount() { return rows.size(); }
        @Override public Check getItem(int i) { return rows.get(i); }
        @Override public long getItemId(int i) { return i; }
        @Override public boolean isEnabled(int position) { return false; }
        @Override public boolean areAllItemsEnabled() { return false; }
        @Override public View getView(int position, View recycled, ViewGroup parent) {
            LinearLayout row = (LinearLayout) recycled;
            if (row == null) {
                row = box(false);
                row.setPadding(dp(12), dp(8), dp(12), dp(10));
                row.addView(text(17, CONTENT, true));
                row.addView(text(14, MUTED, false));
                row.addView(text(15, CONTENT, false));
            }
            Check check = getItem(position);
            row.setBackgroundColor(position % 2 == 0 ? PANEL : 0xff11202c);
            TextView title = (TextView) row.getChildAt(0);
            boolean ok = "ok".equals(check.status) && !check.limited();
            title.setTextColor(ok ? ACCENT : rank(check) < 2 ? ERROR : WARNING);
            title.setText(CheckLabels.title(check));
            ((TextView) row.getChildAt(1)).setText(check.key());
            ((TextView) row.getChildAt(2)).setText(check.summary);
            return row;
        }
    }
}
