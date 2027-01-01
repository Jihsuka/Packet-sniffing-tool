package com.packetsniffer.tools;

import com.packetsniffer.capture.PcapReader;
import com.packetsniffer.model.Packet;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.ThreatDetector;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Runs the bundled labeled scenarios and reports true positives, false
 * positives, and false negatives per rule. This is a calibration check, not a
 * benchmark on real-world traffic.
 */
public final class CalibrationReport {
    private record Case(String file, String expectedAlert) {}

    private static final List<Case> CASES = List.of(
        new Case("samples/normal.pcap", "NONE"),
        new Case("samples/local-traffic.pcap", "NONE"),
        new Case("samples/dhcp-mdns.pcap", "NONE"),
        new Case("samples/ssh-admin.pcap", "NONE"),
        new Case("samples/udp-video.pcap", "NONE"),
        new Case("samples/http-keepalive.pcap", "NONE"),
        new Case("samples/web-dns.pcap", "NONE"),
        new Case("samples/ipv6.pcap", "NONE"),
        new Case("samples/syn-flood.pcap", "SYN_FLOOD"),
        new Case("samples/port-scan.pcap", "PORT_SCAN"),
        new Case("samples/udp-flood.pcap", "UDP_FLOOD")
    );

    private CalibrationReport() {}

    public static String buildReport() throws IOException {
        StringBuilder out = new StringBuilder();
        out.append("Calibration report (bundled synthetic samples)\n");
        out.append("===============================================\n");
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
        out.append("Note: synthetic labeled samples; this is not a real-traffic detection-rate benchmark.\n");
        return out.toString();
    }

    public static void main(String[] args) throws IOException {
        System.out.print(buildReport());
    }
}