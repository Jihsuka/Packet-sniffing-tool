package com.packetsniffer.tools;

import com.packetsniffer.capture.PcapReader;
import com.packetsniffer.model.Packet;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.ThreatDetector;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Held-out boundary check on separate synthetic fixtures. These fixtures use the
 * same generator family as the calibration set but are not part of that report;
 * this is a generalization check, not a real-world benchmark.
 */
public final class HeldOutEvaluation {
    private record Case(String file, String expectedAlert) {}

    private static final List<Case> CASES = List.of(
        new Case("samples/eval/normal.pcap", "NONE"),
        new Case("samples/eval/syn-19.pcap", "NONE"),
        new Case("samples/eval/scan-9.pcap", "NONE"),
        new Case("samples/eval/udp-29.pcap", "NONE"),
        new Case("samples/eval/syn-21.pcap", "SYN_FLOOD"),
        new Case("samples/eval/scan-11.pcap", "PORT_SCAN"),
        new Case("samples/eval/udp-31.pcap", "UDP_FLOOD")
    );

    private HeldOutEvaluation() {}

    public static String buildReport() throws IOException {
        StringBuilder out = new StringBuilder();
        out.append("Held-out evaluation (separate synthetic fixtures)\n");
        out.append("=================================================\n");
        out.append("scenario,packets,alerts,first_alert,result\n");
        int tp = 0, fp = 0, fn = 0;
        for (Case testCase : CASES) {
            List<Packet> packets = PcapReader.read(Path.of(testCase.file()));
            ThreatDetector detector = new ThreatDetector();
            for (Packet packet : packets) detector.analyse(packet);
            List<ThreatAlert> alerts = detector.getAlertHistory();
            String first = alerts.isEmpty() ? "NONE" : alerts.get(0).getAttackType().name();
            boolean expectedNone = testCase.expectedAlert().equals("NONE");
            boolean ok = expectedNone ? alerts.isEmpty()
                : alerts.stream().anyMatch(a -> a.getAttackType().name().equals(testCase.expectedAlert()));
            if (expectedNone) {
                if (ok) {
                    out.append(testCase.file()).append(',').append(packets.size()).append(",0,NONE,ok\n");
                } else {
                    fp++;
                    out.append(testCase.file()).append(',').append(packets.size()).append(',')
                        .append(alerts.size()).append(',').append(first).append(",FP\n");
                }
            } else if (ok) {
                tp++;
                out.append(testCase.file()).append(',').append(packets.size()).append(',')
                    .append(alerts.size()).append(',').append(first).append(",TP\n");
            } else {
                fn++;
                out.append(testCase.file()).append(',').append(packets.size()).append(',')
                    .append(alerts.size()).append(',').append(first).append(",FN\n");
            }
        }
        out.append("\nTP: ").append(tp).append("  FP: ").append(fp).append("  FN: ").append(fn).append('\n');
        out.append("Note: synthetic fixtures with new boundary cases; not independent real-world traffic and not a production false-positive rate.\n");
        return out.toString();
    }

    public static void main(String[] args) throws IOException {
        System.out.print(buildReport());
    }
}