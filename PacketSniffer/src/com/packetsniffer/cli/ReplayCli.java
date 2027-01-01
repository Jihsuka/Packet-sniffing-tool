package com.packetsniffer.cli;

import com.packetsniffer.capture.PcapReader;
import com.packetsniffer.gui.CaseBundle;
import com.packetsniffer.gui.ExportUtil;
import com.packetsniffer.model.Packet;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.ThreatDetector;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Headless replay entry point: load a capture, run the detector, write packets
 * and alerts in CSV/JSON plus a deterministic summary, and exit without Swing.
 */
public final class ReplayCli {
    private ReplayCli() {}

    public static int run(String[] args) {
        String capture = null;
        String out = "cli-output";
        String bundle = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--capture" -> {
                    if (i + 1 >= args.length) return usage("Missing value for --capture");
                    capture = args[++i];
                }
                case "--out" -> {
                    if (i + 1 >= args.length) return usage("Missing value for --out");
                    out = args[++i];
                }
                case "--bundle" -> {
                    if (i + 1 >= args.length) return usage("Missing value for --bundle");
                    bundle = args[++i];
                }
                case "--help", "-h" -> {
                    System.out.println(usageText());
                    return 0;
                }
                default -> {
                    System.err.println("Unknown argument: " + args[i]);
                    System.err.println(usageText());
                    return 2;
                }
            }
        }
        if (capture == null) return usage("Missing --capture");

        try {
            Path input = Path.of(capture);
            if (!Files.isRegularFile(input)) throw new IOException("Capture not found: " + input);
            Path output = Path.of(out);
            Files.createDirectories(output);

            PcapReader.CaptureReadResult result = PcapReader.readDetailed(input);
            ThreatDetector detector = new ThreatDetector();
            for (Packet packet : result.packets()) detector.analyse(packet);
            List<ThreatAlert> alerts = detector.getAlertHistory();

            ExportUtil.exportPacketsCsv(result.packets(), output.resolve("packets.csv").toFile());
            ExportUtil.exportPacketsJson(result.packets(), output.resolve("packets.json").toFile());
            ExportUtil.exportAlertsCsv(alerts, output.resolve("alerts.csv").toFile());
            ExportUtil.exportAlertsJson(alerts, output.resolve("alerts.json").toFile());

            StringBuilder summary = new StringBuilder();
            summary.append("Packet capture replay\n");
            summary.append("=====================\n");
            summary.append("Capture: ").append(input.getFileName()).append('\n');
            summary.append("Packets: ").append(result.packets().size()).append('\n');
            summary.append("Skipped: ").append(result.skipped()).append('\n');
            if (!result.skippedReasons().isEmpty()) {
                summary.append("Skipped reasons: ").append(String.join("; ", result.skippedReasons())).append('\n');
            }
            summary.append("Alerts: ").append(alerts.size()).append('\n');
            for (ThreatAlert alert : alerts) {
                summary.append("- ").append(alert.getAttackType().getName())
                    .append(" from ").append(alert.getSourceIP())
                    .append(" | ").append(alert.getEvidence()).append('\n');
            }

            Files.writeString(output.resolve("summary.txt"), summary, StandardCharsets.UTF_8);

            System.out.println("Replayed " + result.packets().size() + " packets (" + result.skipped() + " skipped)");
            System.out.println("Alerts: " + alerts.size());
            for (ThreatAlert alert : alerts) {
                System.out.println("  " + alert.getAttackType().getName() + " from " + alert.getSourceIP()
                    + " | " + alert.getEvidence());
            }
            if (bundle != null) {
                CaseBundle.export(input.toFile(), result.packets(), result.packets(), alerts,
                    result.skipped(), result.skippedReasons(), Path.of(bundle).toFile());
                System.out.println("Case bundle: " + Path.of(bundle).toAbsolutePath());
            }
            System.out.println("Output: " + output.toAbsolutePath());
            return 0;
        } catch (Exception e) {
            System.err.println("CLI error: " + e.getMessage());
            return 2;
        }
    }

    private static int usage(String message) {
        System.err.println(message);
        System.err.println(usageText());
        return 2;
    }

    private static String usageText() {
        return """
            Usage: java -cp out com.packetsniffer.cli.ReplayCli --capture <file.pcap|pcapng> [--out <dir>] [--bundle <case.zip>]

            Loads a capture, runs the detector, and writes packets.csv/json and
            alerts.csv/json plus summary.txt. With --bundle, also writes a ZIP
            containing the capture, exports, summary, and SHA-256 checksums.
            Exit 0 on success, 2 on bad input.
            """;
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }
}