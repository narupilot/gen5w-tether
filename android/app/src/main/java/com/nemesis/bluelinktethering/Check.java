package com.nemesis.bluelinktethering;

/** One v2 result. Neither command output nor exception messages are stored. */
final class Check {
    final String id;
    final String source;
    final String status;
    final String summary;

    Check(String id, String source, String status, String summary) {
        this.id = id;
        this.source = source;
        this.status = status;
        this.summary = summary;
    }

    String key() { return source + "/" + id; }

    boolean limited() {
        return field("partial").equals("1") || field("truncated").equals("1");
    }

    String field(String name) {
        String prefix = name + "=";
        int start = summary.startsWith(prefix) ? 0 : summary.indexOf("," + prefix) + 1;
        if (start == 0 && !summary.startsWith(prefix)) return "";
        start += prefix.length();
        int end = summary.indexOf(',', start);
        return summary.substring(start, end < 0 ? summary.length() : end);
    }
}
