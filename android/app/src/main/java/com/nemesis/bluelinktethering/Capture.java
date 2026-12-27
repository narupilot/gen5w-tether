package com.nemesis.bluelinktethering;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;

final class Capture {
    static final String[] PHASES = {"initial", "carplay_connected", "comma_wifi_attempt", "simultaneous"};
    final String captureId;
    final String phase;
    final String generatedAt;
    final List<Check> checks;

    Capture(String phase, List<Check> rows) {
        this(UUID.randomUUID().toString(), phase, timestampFormat().format(new Date()), rows);
    }

    Capture(String captureId, String phase, String generatedAt, List<Check> rows) {
        this.captureId = captureId;
        this.phase = phase;
        this.generatedAt = generatedAt;
        this.checks = Collections.unmodifiableList(new ArrayList<>(rows));
    }

    static SimpleDateFormat timestampFormat() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        format.setLenient(false);
        return format;
    }

    int phaseIndex() {
        for (int i = 0; i < PHASES.length; i++) if (PHASES[i].equals(phase)) return i;
        return -1;
    }

    Check find(String id) {
        for (Check check : checks) if (id.equals(check.id)) return check;
        return null;
    }
}
