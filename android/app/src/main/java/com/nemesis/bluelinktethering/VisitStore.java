package com.nemesis.bluelinktethering;

import android.util.JsonReader;
import android.util.JsonToken;
import android.util.JsonWriter;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** All calls are serialized on the application worker. Stream even large visits
 * without retaining an additional array of JSON objects or a full JSON string. */
final class VisitStore {
    static final int MAX_HISTORY = 16;
    static final int MAX_BYTES = 12 * 1024 * 1024;
    private static final String NAME = "diagnostic-captures-v2.json";
    private final File directory;

    VisitStore(File directory) { this.directory = directory; }

    /** Explicit operator recovery only. Do not parse, export or delete damaged input. */
    void preserveUnreadable() throws IOException {
        File current = new File(directory, NAME);
        File backup = new File(directory, NAME + "." + UUID.randomUUID() + ".bak");
        if (!current.isFile() || backup.exists() || !current.renameTo(backup)) throw new IOException("preserve");
    }

    void commit(List<Capture> captures) throws IOException {
        if (captures.size() > MAX_HISTORY) throw new IOException("limit");
        File target = new File(directory, NAME);
        File staged = new File(directory, NAME + ".tmp");
        try {
            try (FileOutputStream output = new FileOutputStream(staged)) {
                write(captures, output);
                output.getFD().sync();
            }
            if (staged.length() > MAX_BYTES || !staged.renameTo(target)) throw new IOException("commit");
        } finally {
            // This is only the uncommitted app-private temporary file.
            if (staged.exists()) staged.delete();
        }
    }

    static void write(List<Capture> captures, OutputStream output) throws IOException {
        JsonWriter writer = new JsonWriter(new BufferedWriter(new OutputStreamWriter(output, "UTF-8")));
        writer.beginObject().name("schema_version").value(2).name("captures").beginArray();
        for (Capture capture : captures) {
            writer.beginObject().name("capture_id").value(capture.captureId)
                    .name("phase").value(capture.phase).name("generated_at").value(capture.generatedAt)
                    .name("checks").beginArray();
            for (Check check : capture.checks) {
                writer.beginObject().name("id").value(check.id).name("source").value(check.source)
                        .name("status").value(check.status).name("summary").value(check.summary).endObject();
            }
            writer.endArray().endObject();
        }
        writer.endArray().endObject();
        writer.flush();
        output.write('\n');
    }

    List<Capture> load() throws IOException {
        File file = new File(directory, NAME);
        List<Capture> list = new ArrayList<>();
        if (!file.exists()) return list;
        if (file.length() > MAX_BYTES) throw new IOException("size");
        try (JsonReader reader = new JsonReader(new BufferedReader(
                new InputStreamReader(new FileInputStream(file), "UTF-8")))) {
            boolean version = false;
            boolean array = false;
            Set<String> ids = new HashSet<>();
            reader.beginObject();
            while (reader.hasNext()) {
                String key = reader.nextName();
                if ("schema_version".equals(key) && !version && reader.peek() == JsonToken.NUMBER) {
                    version = reader.nextInt() == 2;
                    if (!version) throw new IOException("version");
                } else if ("captures".equals(key) && !array) {
                    array = true;
                    reader.beginArray();
                    while (reader.hasNext()) {
                        if (list.size() >= MAX_HISTORY) throw new IOException("limit");
                        Capture capture = readCapture(reader);
                        if (!ids.add(capture.captureId)) throw new IOException("duplicate");
                        list.add(capture);
                    }
                    reader.endArray();
                } else throw new IOException("field");
            }
            reader.endObject();
            if (!version || !array || reader.peek() != JsonToken.END_DOCUMENT) throw new IOException("history");
        } catch (IllegalArgumentException | IllegalStateException | ParseException e) {
            throw new IOException("invalid history");
        }
        return list;
    }

    private static String string(JsonReader reader) throws IOException {
        if (reader.peek() != JsonToken.STRING) throw new IOException("type");
        return reader.nextString();
    }

    private static Capture readCapture(JsonReader reader) throws IOException, ParseException {
        String id = null, phase = null, time = null;
        List<Check> checks = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        reader.beginObject();
        while (reader.hasNext()) {
            String name = reader.nextName();
            if ("capture_id".equals(name) && id == null) id = string(reader);
            else if ("phase".equals(name) && phase == null) phase = string(reader);
            else if ("generated_at".equals(name) && time == null) time = string(reader);
            else if ("checks".equals(name) && checks.isEmpty()) {
                reader.beginArray();
                while (reader.hasNext()) {
                    if (checks.size() >= CollectorProtocol.MAX_CHECKS) throw new IOException("limit");
                    Check check = readCheck(reader);
                    if (!keys.add(check.key())) throw new IOException("duplicate");
                    checks.add(check);
                }
                reader.endArray();
                if (checks.isEmpty()) throw new IOException("empty capture");
            } else throw new IOException("invalid capture");
        }
        reader.endObject();
        SimpleDateFormat format = Capture.timestampFormat();
        if (id == null || !UUID.fromString(id).toString().equals(id) || time == null || time.length() != 20
                || !format.format(format.parse(time)).equals(time) || checks.isEmpty()) throw new IOException("metadata");
        Capture capture = new Capture(id, phase, time, checks);
        if (capture.phaseIndex() < 0) throw new IOException("phase");
        return capture;
    }

    private static final Pattern TOKEN = Pattern.compile("[a-z][a-z0-9_]{0,63}");
    private static final Pattern STATUS = Pattern.compile("ok|unsupported|permission_denied|failed");
    private static final Pattern LOCAL_ID = Pattern.compile(
            "active_network|network_transport|ap_owner|connected_clients|upstream_authorization|framework"
            + "|visible_interfaces|android_network_(?:api|truncated|[0-9]{1,3})|android_link_[0-9]{1,3}"
            + "|collector_(?:available|launch|timeout|protocol|incomplete|result|exit)");
    private static final Pattern LOCAL_FIELD = Pattern.compile(
            "(?:active|connected|requires_api|total|up|ipv4|ipv6|api_level|available|reported|included|truncated"
            + "|network_id|ifindex|capabilities|links|addresses|dns_records|default_routes|complete"
            + "|transport_(?:wifi|cellular|ethernet|bluetooth|vpn)"
            + "|cap_(?:internet|not_metered|not_restricted|trusted|not_vpn|validated))=(?:[0-9]{1,10}|unknown)"
            + "|type=(?:Wi-Fi|cellular|Ethernet|Bluetooth|other)"
            + "|reason=(?:query_failed|service_unavailable|interfaces_unavailable|capabilities_unavailable"
            + "|not_exposed|launch_failed|executable_unavailable)");
    // 0.3.0 wrote these literal sentences. Do not accept arbitrary prose in a
    // private file merely because a row names a framework source.
    private static final Set<String> LEGACY = new HashSet<>(java.util.Arrays.asList(
            "A network connection alone cannot establish whether upstream sharing is authorized.",
            "Android connectivity service is unavailable.",
            "Android denied access to connectivity state.",
            "Android denied access to transport details.",
            "Android reports an active network with no recognized transport.",
            "Android reports no active network.",
            "Connectivity state could not be read.",
            "Detailed network transport capabilities require Android 5.0 or later.",
            "No active network capabilities are available.",
            "No active network transport is reported.",
            "Public Android APIs do not identify which service owns an access point.",
            "Public Android APIs do not provide the access point client list or DHCP leases.",
            "Some collector output was incomplete or did not match the diagnostics format.",
            "The NEMESIS collector exceeded the 120 second time limit.",
            "The NEMESIS diagnostics command could not be started.",
            "The active network has no reported capability details.",
            "The collector did not complete successfully.",
            "The collector ended without its completion marker; results may be incomplete.",
            "The collector returned no structured diagnostic results.",
            "The installed NEMESIS command is unavailable; privileged diagnostics were not started.",
            "The platform denied the NEMESIS diagnostics command.",
            "Transport details could not be read."
    ));
    private static final Pattern LEGACY_TRANSPORT = Pattern.compile(
            "Android reports an active (?:Wi-Fi|cellular|Ethernet|Bluetooth|other) network that is (?:not )?connected[.]"
            + "|Active network transports: (?:Wi-Fi|cellular|Ethernet|Bluetooth)"
            + "(?:, (?:Wi-Fi|cellular|Ethernet|Bluetooth)){0,3}[.]");

    private static boolean validLocal(Check row) {
        if (!("android_service".equals(row.source) || "android_framework".equals(row.source)
                || "android_network".equals(row.source) || "nemesis".equals(row.source))
                || !LOCAL_ID.matcher(row.id).matches()) return false;
        if (LEGACY.contains(row.summary) || LEGACY_TRANSPORT.matcher(row.summary).matches()) return true;
        for (String pair : row.summary.split(",", -1)) if (!LOCAL_FIELD.matcher(pair).matches()) return false;
        return true;
    }

    private static Check readCheck(JsonReader reader) throws IOException {
        String id = null, source = null, status = null, summary = null;
        reader.beginObject();
        while (reader.hasNext()) {
            String key = reader.nextName();
            if ("id".equals(key) && id == null) id = string(reader);
            else if ("source".equals(key) && source == null) source = string(reader);
            else if ("status".equals(key) && status == null) status = string(reader);
            else if ("summary".equals(key) && summary == null) summary = string(reader);
            else throw new IOException("invalid row");
        }
        reader.endObject();
        if (id == null || source == null || status == null || summary == null
                || !TOKEN.matcher(id).matches() || !TOKEN.matcher(source).matches()
                || !STATUS.matcher(status).matches() || summary.isEmpty() || summary.length() > 512) throw new IOException("invalid row");
        Check row = new Check(id, source, status, summary);
        if (!CollectorProtocol.valid(row) && !validLocal(row)) throw new IOException("unrecognized row");
        return row;
    }
}
