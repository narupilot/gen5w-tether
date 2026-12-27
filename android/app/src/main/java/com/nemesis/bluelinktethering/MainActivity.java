package com.nemesis.bluelinktethering;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.widget.AdapterView;
import android.widget.Toast;

import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Only operator actions can initiate a capture or export. Launch intents carry no arguments. */
public final class MainActivity extends Activity {
    private static final int REQUEST_EXPORT = 19;
    private static final long COLLECTOR_TIMEOUT_MS = 120000L;
    private static final String NEMESIS_BINARY = "/system/xbin/nemesis";
    private static final String COLLECTOR_COMMAND = "/system/bin/sh /data/nemesis/apps/5w.bluelink.tethering/bin/diagnose.sh";
    private static final UsbExport.Mounts MOUNTS = () -> new FileReader("/proc/mounts");
    // A reopened activity must load only after an earlier activity has finished committing.
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final List<Capture> captures = new ArrayList<>();
    private ConsoleScreen screen;
    private VisitStore store;
    private boolean ready, working, awaitingPicker, unsaved;
    private volatile boolean destroyed;
    private volatile Process activeProcess;
    private volatile int received;
    private long startedAt;
    private Uri deferredExport;

    private final Runnable elapsedUpdater = new Runnable() {
        @Override public void run() {
            if (!working || destroyed) return;
            screen.setMessage(getString(R.string.running,
                    (SystemClock.elapsedRealtime() - startedAt) / 1000L, received), false);
            handler.postDelayed(this, 500);
        }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        store = new VisitStore(getFilesDir());
        screen = new ConsoleScreen(this);
        screen.phase.setOnItemSelectedListener(new Selection() {
            @Override public void selected(int index) { screen.hint.setText(screen.hints[index]); }
        });
        screen.history.setOnItemSelectedListener(new Selection() {
            @Override public void selected(int index) {
                if (index >= 0 && index < captures.size())
                    screen.display(captures.get(captures.size() - 1 - index));
            }
        });
        screen.close.setOnClickListener(view -> onBackPressed());
        screen.capture.setOnClickListener(view -> refreshSnapshot());
        screen.export.setOnClickListener(view -> chooseExport());
        screen.delete.setOnClickListener(view -> confirmDelete());
        if (state != null) {
            screen.phase.setSelection(state.getInt("phase", 0));
            awaitingPicker = state.getBoolean("picker", false);
        }
        screen.hint.setText(screen.hints[screen.phase.getSelectedItemPosition()]);
        begin(R.string.loading);
        WORKER.execute(() -> {
            try {
                final List<Capture> saved = store.load();
                post(() -> {
                    ready = true;
                    captures.addAll(saved);
                    screen.history(captures, 0);
                    finishWork(getString(saved.size() >= VisitStore.MAX_HISTORY ? R.string.full : R.string.idle),
                            saved.size() >= VisitStore.MAX_HISTORY);
                    if (deferredExport != null) {
                        Uri uri = deferredExport;
                        deferredExport = null;
                        export(null, uri);
                    }
                });
            } catch (IOException | RuntimeException error) {
                post(this::storageFailure);
            }
        });
    }

    private void storageFailure() {
        finishWork(getString(R.string.storage_failure), true);
        screen.capture.setText(R.string.new_history);
        screen.capture.setEnabled(true);
        screen.capture.setAlpha(1f);
        screen.capture.setOnClickListener(view -> new AlertDialog.Builder(this)
                .setMessage(R.string.preserve_history).setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.new_history, (dialog, button) -> {
                    begin(R.string.saving);
                    WORKER.execute(() -> {
                        try {
                            store.preserveUnreadable();
                            post(() -> {
                                ready = true;
                                screen.capture.setText(R.string.capture);
                                screen.capture.setOnClickListener(start -> refreshSnapshot());
                                screen.history(captures, 0);
                                finishWork(getString(R.string.preserved), false);
                            });
                        } catch (IOException | RuntimeException error) { post(this::storageFailure); }
                    });
                }).show());
    }

    private abstract static class Selection implements AdapterView.OnItemSelectedListener {
        abstract void selected(int index);
        @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
            selected(position);
        }
        @Override public void onNothingSelected(AdapterView<?> parent) { }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("phase", screen.phase.getSelectedItemPosition());
        state.putBoolean("picker", awaitingPicker);
        super.onSaveInstanceState(state);
    }

    private void post(Runnable action) {
        handler.post(() -> { if (!destroyed && !isFinishing()) action.run(); });
    }

    private void begin(int message) {
        working = true;
        screen.enable(true, ready, captures.size(), unsaved);
        screen.setMessage(getString(message), false);
    }

    private void finishWork(String message, boolean warning) {
        working = false;
        handler.removeCallbacks(elapsedUpdater);
        screen.enable(awaitingPicker, ready, captures.size(), unsaved);
        screen.setMessage(message, warning);
    }

    private void refreshSnapshot() {
        if (working || awaitingPicker || !ready || unsaved || captures.size() >= VisitStore.MAX_HISTORY) return;
        final String phase = Capture.PHASES[screen.phase.getSelectedItemPosition()];
        final List<Capture> next = new ArrayList<>(captures);
        received = 0;
        startedAt = SystemClock.elapsedRealtime();
        begin(R.string.loading);
        handler.post(elapsedUpdater);
        WORKER.execute(() -> {
            if (destroyed) return;
            List<Check> rows = new ArrayList<>();
            try {
                rows.addAll(FrameworkChecks.collect(getApplicationContext()));
            } catch (RuntimeException | LinkageError error) {
                rows.add(new Check("framework", "android_service", "failed", "reason=query_failed"));
            }
            try {
                collectNemesisChecks(rows);
            } catch (RuntimeException error) {
                rows.add(new Check("collector_launch", "nemesis", failure(error), "reason=query_failed"));
            }
            if (destroyed) return;
            post(() -> {
                handler.removeCallbacks(elapsedUpdater);
                screen.setMessage(getString(R.string.saving), false);
            });
            final Capture capture = new Capture(phase, rows);
            next.add(capture);
            final boolean saved = commit(next);
            post(() -> {
                // On a failed commit keep the current result exportable, but do
                // not mutate the original history or present it as persisted.
                unsaved = !saved;
                captures.add(capture);
                screen.history(captures, 0);
                if (unsaved) finishWork(getString(R.string.unsaved), true);
                else if (captures.size() == VisitStore.MAX_HISTORY) finishWork(getString(R.string.full), true);
                else finishWork(CheckLabels.guidance(capture), capture.find("collector_available") != null);
            });
        });
    }

    private static String failure(Exception e) {
        return e instanceof SecurityException ? "permission_denied" : "failed";
    }

    private void collectNemesisChecks(List<Check> result) {
        if (destroyed) return;
        File binary = new File(NEMESIS_BINARY);
        if (!binary.isFile() || !binary.canExecute()) {
            result.add(new Check("collector_available", "nemesis", binary.isFile() ? "permission_denied" : "unsupported",
                    "reason=executable_unavailable"));
            return;
        }
        final Process process;
        try {
            process = new ProcessBuilder(NEMESIS_BINARY, "root", "-c", COLLECTOR_COMMAND).redirectErrorStream(true).start();
            activeProcess = process;
        } catch (IOException | SecurityException e) {
            result.add(new Check("collector_launch", "nemesis", failure(e), "reason=launch_failed"));
            return;
        }
        final AtomicBoolean timedOut = new AtomicBoolean();
        Timer timer = new Timer("diagnostics-timeout", true);
        timer.schedule(new TimerTask() {
            @Override public void run() {
                timedOut.set(true);
                process.destroy();
            }
        }, COLLECTOR_TIMEOUT_MS);
        String issue = null;
        try (InputStream input = process.getInputStream()) {
            process.getOutputStream().close();
            if (destroyed) return;
            issue = CollectorProtocol.read(input, result, count -> received = count);
            if (issue == null) {
                if (process.waitFor() != 0) issue = "collector_exit";
            }
        } catch (IOException e) {
            issue = "collector_protocol";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            issue = "collector_incomplete";
        } finally {
            timer.cancel();
            process.destroy();
            activeProcess = null;
        }
        if (timedOut.get()) issue = "collector_timeout";
        if (issue != null) result.add(new Check(issue, "nemesis", "failed", "complete=0"));
    }

    private boolean commit(List<Capture> next) {
        try {
            store.commit(next);
            return true;
        } catch (IOException | RuntimeException error) {
            return false;
        }
    }

    private void confirmDelete() {
        if (!ready || unsaved || working || awaitingPicker || captures.isEmpty()) return;
        int selection = screen.history.getSelectedItemPosition();
        int index = captures.size() - 1 - selection;
        if (index < 0 || index >= captures.size()) return;
        Capture target = captures.get(index);
        new AlertDialog.Builder(this).setTitle(R.string.confirm_delete)
                .setMessage(screen.history.getSelectedItem().toString())
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.delete, (dialog, button) -> {
                    if (working || awaitingPicker || !captures.contains(target)) return;
                    List<Capture> next = new ArrayList<>(captures);
                    next.remove(target);
                    begin(R.string.saving);
                    WORKER.execute(() -> {
                        boolean committed = commit(next);
                        post(() -> {
                            if (committed) {
                                captures.remove(target);
                                screen.history(captures, Math.max(0, Math.min(selection, captures.size() - 1)));
                            }
                            finishWork(getString(committed ? R.string.deleted : R.string.delete_failure), !committed);
                        });
                    });
                }).show();
    }

    private void chooseExport() {
        if (working || awaitingPicker || captures.isEmpty()) return;
        begin(R.string.reading_usb);
        WORKER.execute(() -> {
            try {
                List<UsbExport.Volume> volumes = UsbExport.targets(MOUNTS, new File("/storage"));
                post(() -> showDestinations(volumes));
            } catch (IOException | RuntimeException error) {
                post(() -> showDestinations(Collections.emptyList()));
            }
        });
    }

    private void showDestinations(List<UsbExport.Volume> volumes) {
        finishWork(getString(volumes.isEmpty() ? R.string.no_usb : R.string.destinations), volumes.isEmpty());
        String[] labels = new String[volumes.size() + 1];
        for (int i = 0; i < volumes.size(); i++) labels[i] = volumes.get(i).root.getPath();
        labels[volumes.size()] = getString(R.string.choose_document);
        new AlertDialog.Builder(this).setTitle(R.string.destinations)
                .setItems(labels, (dialog, index) -> {
                    if (index == volumes.size()) chooseDocument();
                    else export(volumes.get(index), null);
                }).setNegativeButton(android.R.string.cancel, null).show();
    }

    private void chooseDocument() {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_LOCAL_ONLY, true);
        intent.putExtra(Intent.EXTRA_TITLE, UsbExport.newName());
        try {
            awaitingPicker = true;
            screen.enable(true, ready, captures.size(), unsaved);
            startActivityForResult(intent, REQUEST_EXPORT);
        } catch (RuntimeException e) {
            awaitingPicker = false;
            finishWork(getString(R.string.no_provider), true);
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_EXPORT || !awaitingPicker) return;
        awaitingPicker = false;
        Uri destination = data == null ? null : data.getData();
        if (resultCode != RESULT_OK) {
            if (ready) finishWork(getString(R.string.export_cancelled), false);
        } else if (destination == null || !"content".equals(destination.getScheme()) || destination.getAuthority() == null) {
            if (ready) finishWork(getString(R.string.export_failure), true);
        } else if (ready) {
            export(null, destination);
        } else {
            deferredExport = destination;
        }
    }

    private void export(UsbExport.Volume volume, Uri destination) {
        if (working || awaitingPicker || captures.isEmpty()) return;
        List<Capture> snapshot = new ArrayList<>(captures);
        UsbExport.Content content = output -> VisitStore.write(snapshot, output);
        begin(R.string.exporting);
        WORKER.execute(() -> {
            String result = getString(R.string.exported, snapshot.size());
            boolean verified = false;
            try {
                if (volume != null) {
                    File file = UsbExport.export(volume, MOUNTS, content);
                    result += "\n" + file.getPath();
                } else {
                    byte[] expected;
                    try (OutputStream stream = getContentResolver().openOutputStream(destination, "wt")) {
                        expected = UsbExport.write(stream, content);
                    }
                    try (InputStream check = getContentResolver().openInputStream(destination)) {
                        UsbExport.verify(check, expected);
                    }
                }
                verified = true;
            } catch (SecurityException e) {
                result = getString(R.string.export_denied);
            } catch (IOException | RuntimeException e) {
                result = getString(R.string.export_failure);
            }
            final String message = result;
            final boolean success = verified;
            post(() -> {
                finishWork(message, !success);
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            });
        });
    }

    @Override public void onBackPressed() {
        if (working || awaitingPicker) {
            Toast.makeText(this, R.string.busy, Toast.LENGTH_SHORT).show();
        } else if (unsaved) {
            new AlertDialog.Builder(this).setMessage(R.string.unsaved)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.close, (dialog, button) -> finish()).show();
        } else finish();
    }

    @Override public void finish() {
        try {
            super.finish();
        } catch (SecurityException e) {
            // Some Gen5W builds also check GET_TASKS while leaving an activity.
            try { moveTaskToBack(true); } catch (SecurityException ignored) { }
        }
    }

    @Override protected void onDestroy() {
        destroyed = true;
        handler.removeCallbacksAndMessages(null);
        Process process = activeProcess;
        if (process != null) process.destroy();
        super.onDestroy();
    }
}
