package com.packetsniffer.gui;

import com.packetsniffer.model.Packet;
import com.packetsniffer.security.ThreatAlert;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Writes a self-contained evidence bundle: the original capture, full and
 * filtered packet exports, alert exports, a summary, and SHA-256 checksums.
 */
public final class CaseBundle {
    private CaseBundle() {}

    public static void export(File capture, List<Packet> all, List<Packet> view,
            List<ThreatAlert> alerts, int skipped, List<String> skippedReasons, File zip) throws IOException {
        Path target = zip.toPath().toAbsolutePath();
        Path parent = target.getParent();
        if (parent != null) Files.createDirectories(parent);

        Path temp = Files.createTempDirectory("packet-case-bundle-");
        try {
            Files.createDirectories(temp.resolve("capture"));
            Files.copy(capture.toPath(), temp.resolve("capture").resolve(capture.getName()));

            ExportUtil.exportPacketsCsv(all, temp.resolve("packets.csv").toFile());
            ExportUtil.exportPacketsJson(all, temp.resolve("packets.json").toFile());
            ExportUtil.exportPacketsCsv(view, temp.resolve("view-packets.csv").toFile());
            ExportUtil.exportPacketsJson(view, temp.resolve("view-packets.json").toFile());
            ExportUtil.exportAlertsCsv(alerts, temp.resolve("alerts.csv").toFile());
            ExportUtil.exportAlertsJson(alerts, temp.resolve("alerts.json").toFile());

            StringBuilder summary = new StringBuilder();
            summary.append("Case bundle\n");
            summary.append("===========\n");
            summary.append("Capture: ").append(capture.getName()).append('\n');
            summary.append("All packets: ").append(all.size()).append('\n');
            summary.append("View packets: ").append(view.size()).append('\n');
            summary.append("Skipped packets: ").append(skipped).append('\n');
            if (!skippedReasons.isEmpty()) {
                summary.append("Skipped reasons: ").append(String.join("; ", skippedReasons)).append('\n');
            }
            summary.append("Alerts: ").append(alerts.size()).append('\n');
            for (ThreatAlert alert : alerts) {
                summary.append("- ").append(alert.getAttackType().getName())
                    .append(" from ").append(alert.getSourceIP())
                    .append(" | ").append(alert.getEvidence()).append('\n');
            }
            Files.writeString(temp.resolve("summary.txt"), summary, StandardCharsets.UTF_8);

            List<Path> files;
            List<String> checksumLines = new ArrayList<>();
            try (var stream = Files.walk(temp)) {
                files = stream.filter(Files::isRegularFile)
                    .sorted((a, b) -> relativize(temp, a).compareTo(relativize(temp, b)))
                    .toList();
            }
            for (Path file : files) {
                checksumLines.add(sha256(file) + "  " + relativize(temp, file));
            }
            Files.writeString(temp.resolve("SHA256SUMS.txt"),
                String.join("\n", checksumLines) + "\n", StandardCharsets.UTF_8);

            try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(zip))) {
                List<Path> zipFiles = Files.walk(temp).filter(Files::isRegularFile)
                    .sorted((a, b) -> relativize(temp, a).compareTo(relativize(temp, b)))
                    .toList();
                for (Path file : zipFiles) {
                    ZipEntry entry = new ZipEntry(relativize(temp, file).replace('\\', '/'));
                    entry.setTime(0L); // fixed timestamp for deterministic bundles
                    out.putNextEntry(entry);
                    Files.copy(file, out);
                    out.closeEntry();
                }
            }
        } finally {
            deleteRecursively(temp);
        }
    }

    private static String relativize(Path root, Path file) {
        return root.relativize(file).toString().replace('\\', '/');
    }

    private static String sha256(Path file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(Files.readAllBytes(file));
            return HexFormat.of().formatHex(hash);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (!Files.exists(path)) return;
        try (var stream = Files.walk(path)) {
            for (Path item : stream.sorted((a, b) -> b.compareTo(a)).toList()) {
                Files.deleteIfExists(item);
            }
        }
    }
}