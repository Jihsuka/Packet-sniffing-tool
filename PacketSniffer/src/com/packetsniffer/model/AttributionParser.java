package com.packetsniffer.model;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads a tab-separated attribution log:
 * start end pid process image localIp localPort remoteIp remotePort protocol [vpn]
 *
 * Times are ISO local date-times, for example 2026-01-15T10:00:00.000.
 * The optional vpn field is true/false/1/0; omit it when VPN metadata is unavailable.
 * Blank lines and lines beginning with # are ignored.
 */
public final class AttributionParser {
    private AttributionParser() {}

    public static List<ProcessAttributionEvent> parse(Path file) throws IOException {
        List<ProcessAttributionEvent> events = new ArrayList<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (line.startsWith("\uFEFF")) line = line.substring(1).trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] f = line.split("\\t", -1);
            if (f.length == 11 && f[0].equals("start")) continue;
            if (f.length != 10 && f.length != 11) {
                throw new IOException("line " + (i + 1) + ": expected 10 or 11 tab-separated fields, got " + f.length);
            }
            Boolean vpn = null;
            if (f.length == 11) {
                String v = f[10].trim().toLowerCase();
                if (v.equals("true") || v.equals("1")) vpn = Boolean.TRUE;
                else if (v.equals("false") || v.equals("0")) vpn = Boolean.FALSE;
                else throw new IOException("line " + (i + 1) + ": vpn must be true/false or 1/0");
            }
            try {
                events.add(new ProcessAttributionEvent(
                    LocalDateTime.parse(f[0].trim()),
                    LocalDateTime.parse(f[1].trim()),
                    Integer.parseInt(f[2].trim()),
                    f[3].trim(),
                    f[4].trim(),
                    f[5].trim(),
                    Integer.parseInt(f[6].trim()),
                    f[7].trim(),
                    Integer.parseInt(f[8].trim()),
                    f[9].trim(),
                    vpn
                ));
            } catch (RuntimeException e) {
                throw new IOException("line " + (i + 1) + ": " + e.getMessage(), e);
            }
        }
        return events;
    }
}