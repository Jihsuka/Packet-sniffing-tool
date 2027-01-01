import com.packetsniffer.capture.CaptureEngine;
import com.packetsniffer.capture.PcapReader;
import com.packetsniffer.cli.ReplayCli;
import com.packetsniffer.gui.ExportUtil;
import com.packetsniffer.model.Packet;
import com.packetsniffer.model.TCPPacket;
import com.packetsniffer.model.UDPPacket;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.ThreatDetector;
import com.packetsniffer.model.ApplicationInfo;
import com.packetsniffer.model.AttributionMatcher;
import com.packetsniffer.model.AttributionParser;
import com.packetsniffer.model.ProcessAttributionEvent;
import com.packetsniffer.model.HTTPPacket;
import com.packetsniffer.model.DNSPacket;
import com.packetsniffer.model.SourceFlow;
import com.packetsniffer.model.SourceSummary;
import com.packetsniffer.security.DetectorSettings;
import com.packetsniffer.tools.CalibrationReport;
import com.packetsniffer.tools.HeldOutEvaluation;


import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Dependency-free smoke test for the replay reader, detector, block/allow
 * behaviour and exporters. Run with scripts/test.sh or scripts/test.ps1.
 */
public class SmokeTest {
    private static int passed;
    private static int failed;

    public static void main(String[] args) throws Exception {
        List<Packet> normal = PcapReader.read(Path.of("samples/normal.pcap"));
        check(normal.size() == 64, "normal sample has 64 packets, got " + normal.size());

        ThreatDetector normalDetector = new Detector();
        for (Packet p : normal) normalDetector.analyse(p);
        check(normalDetector.getAlertCount() == 0, "normal sample has no alerts");

        List<Packet> syn = PcapReader.read(Path.of("samples/syn-flood.pcap"));
        ThreatDetector synDetector = new Detector();
        for (Packet p : syn) synDetector.analyse(p);
        check(synDetector.getAlertCount() == 1, "SYN flood sample has one alert");
        ThreatAlert synAlert = synDetector.getAlertHistory().get(0);
        check(synAlert.getAttackType().name().equals("SYN_FLOOD"), "alert is SYN_FLOOD");
        check(synAlert.getPacketCount() == 20, "SYN alert counts 20 packets, got " + synAlert.getPacketCount());
        check(synAlert.getEvidence().contains("20 packet(s) in 5s"), "SYN alert has evidence");
        check(synAlert.getDestinationIP() != null && synAlert.getDestinationIP().startsWith("192.168.1"),
            "SYN alert has destination evidence");

        List<Packet> scan = PcapReader.read(Path.of("samples/port-scan.pcap"));
        ThreatDetector scanDetector = new Detector();
        for (Packet p : scan) scanDetector.analyse(p);
        check(scanDetector.getAlertCount() == 1, "port scan sample has one alert");
        check(scanDetector.getAlertHistory().get(0).getAttackType().name().equals("PORT_SCAN"),
                    "alert is PORT_SCAN");

                List<Packet> udp = PcapReader.read(Path.of("samples/udp-flood.pcap"));
        check(udp.size() == 40, "UDP flood sample has 40 packets, got " + udp.size());
        ThreatDetector udpDetector = new Detector();
        for (Packet p : udp) udpDetector.analyse(p);
        check(udpDetector.getAlertCount() == 1, "UDP flood sample has one alert");
        check(udpDetector.getAlertHistory().get(0).getAttackType().name().equals("UDP_FLOOD"),
            "UDP flood alert is UDP_FLOOD");
        check(udpDetector.getAlertHistory().get(0).getPacketCount() == 30,
            "UDP flood alert counts 30 packets, got " + udpDetector.getAlertHistory().get(0).getPacketCount());

        // Exactly 29 UDP packets stay below the 30-packet threshold; 30 fire.
        ThreatDetector below = new Detector();
        for (int i = 0; i < 29; i++) below.analyse(udpProbe(i, LocalDateTime.of(2026, 1, 15, 10, 5, 0)));
        check(below.getAlertCount() == 0, "29 UDP packets do not trigger a flood");
        ThreatDetector at = new Detector();
        for (int i = 0; i < 30; i++) at.analyse(udpProbe(i, LocalDateTime.of(2026, 1, 15, 10, 5, 0)));
        check(at.getAlertCount() == 1, "30 UDP packets trigger a flood");
        check(at.getAlertHistory().get(0).getPacketCount() == 30,
            "UDP boundary alert counts 30 packets");

        List<Packet> web = PcapReader.read(Path.of("samples/web-dns.pcap"));
        ThreatDetector webDetector = new Detector();
        for (Packet p : web) webDetector.analyse(p);
        check(webDetector.getAlertCount() == 0, "web/DNS sample has no alerts");
        boolean dns = web.stream().anyMatch(p -> p instanceof DNSPacket dnsPacket && !dnsPacket.getQuery().isEmpty());
        check(dns, "web/DNS sample contains a DNS packet with a query");

        check(noAlerts("samples/local-traffic.pcap"), "loopback/link-local/private sample has no false-positive alert");
        check(noAlerts("samples/dhcp-mdns.pcap"), "DHCP/mDNS sample has no alerts");
        check(noAlerts("samples/ssh-admin.pcap"), "SSH/admin sample has no alerts");
        check(noAlerts("samples/udp-video.pcap"), "UDP video sample has no alerts");
        check(noAlerts("samples/http-keepalive.pcap"), "HTTP keep-alive sample has no alerts");

        String calibration = CalibrationReport.buildReport();
        check(calibration.contains("TP: 3") && calibration.contains("FP: 0") && calibration.contains("FN: 0"),
            "calibration report has 3 TP / 0 FP / 0 FN");

        String heldOut = HeldOutEvaluation.buildReport();
        check(heldOut.contains("TP: 3") && heldOut.contains("FP: 0") && heldOut.contains("FN: 0"),
            "held-out report has 3 TP / 0 FP / 0 FN");

        SourceSummary synSummary = SourceSummary.from(syn);
        check(synSummary.flows().size() == 1, "SYN flood has one observed flow");
        SourceFlow synFlow = synSummary.flows().get(0);
        check(synFlow.getPacketCount() == 30, "SYN flow counts 30 packets, got " + synFlow.getPacketCount());
        check(synFlow.getSourceIP().equals("10.0.0.50"), "SYN flow source IP is 10.0.0.50");
        check(synFlow.getDestinationIP().equals("192.168.1.100"), "SYN flow destination is 192.168.1.100");
        check(synFlow.getSourcePortMin() == 40000 && synFlow.getSourcePortMax() == 40029,
            "SYN flow source ports are 40000-40029");
        check(synFlow.getDestinationPortMin() == 80 && synFlow.getDestinationPortMax() == 80,
            "SYN flow destination port is 80");

        SourceSummary scanSummary = SourceSummary.from(scan);
        check(scanSummary.flows().size() == 1, "port scan has one observed source/destination flow");
        SourceFlow scanFlow = scanSummary.flows().get(0);
        check(scanFlow.getPacketCount() == 14, "port scan flow counts 14 packets");
        check(scanFlow.getSourceIP().equals("10.0.0.77"), "port scan source is 10.0.0.77");
        check(scanFlow.getDestinationPortMin() == 20 && scanFlow.getDestinationPortMax() == 33,
            "port scan destination ports are 20-33");

        List<Packet> pcapng = PcapReader.read(Path.of("samples/syn-flood.pcapng"));
        check(pcapng.size() == syn.size(), "pcapng replay reads the same packet count");

        PcapReader.CaptureReadResult v6 = PcapReader.readDetailed(Path.of("samples/ipv6.pcap"));
        check(v6.packets().size() == 6, "IPv6 sample reads 6 packets, got " + v6.packets().size());
        check(v6.skipped() == 0, "IPv6 sample has no skipped packets");
        boolean hasV6Tcp = v6.packets().stream().anyMatch(p -> p.getSourceIP().startsWith("2001:db8:"));
        check(hasV6Tcp, "IPv6 sample contains IPv6 TCP traffic");

        PcapReader.CaptureReadResult edge = PcapReader.readDetailed(Path.of("samples/edge.pcap"));
        check(edge.packets().size() == 1, "edge fixture decodes 1 packet, got " + edge.packets().size());
        check(edge.skipped() == 1, "edge fixture reports 1 skipped packet, got " + edge.skipped());

        // Block/allow is explicit and affects subsequent packets.
        TCPPacket probe = new TCPPacket(9999, "10.0.0.50", "192.168.1.100", 60, new byte[60],
            40000, 80, true, false, false, false, 1, 65535, LocalDateTime.of(2026, 1, 15, 10, 0, 1));
        ThreatDetector control = new Detector();
        check(control.analyse(probe), "probe is allowed before blocking");
        check(control.blockIP("10.0.0.50"), "blockIP returns true");
        check(!control.analyse(probe), "blocked IP is dropped");
        control.allowIP("10.0.0.50");
        check(control.analyse(probe), "allowed IP is permitted again");

        // Export round-trip.
        File csv = File.createTempFile("packets-", ".csv");
        File json = File.createTempFile("packets-", ".json");
        File alertCsv = File.createTempFile("alerts-", ".csv");
        File alertJson = File.createTempFile("alerts-", ".json");
        try {
            ExportUtil.exportPacketsCsv(normal, csv);
            String csvText = Files.readString(csv.toPath(), StandardCharsets.UTF_8);
            check(csvText.contains("source_ip") && csvText.contains("192.168.1.100"), "packet CSV has headers/data");

            ExportUtil.exportPacketsJson(normal, json);
            String jsonText = Files.readString(json.toPath(), StandardCharsets.UTF_8);
            check(jsonText.contains("\"packets\"") && jsonText.contains("192.168.1.100"), "packet JSON has data");

            ExportUtil.exportAlertsCsv(List.of(synAlert), alertCsv);
            String alertCsvText = Files.readString(alertCsv.toPath(), StandardCharsets.UTF_8);
            check(alertCsvText.contains("SYN Flood") && alertCsvText.contains("20 packet(s)"),
                "alert CSV has evidence");

            ExportUtil.exportAlertsJson(List.of(synAlert), alertJson);
            String alertJsonText = Files.readString(alertJson.toPath(), StandardCharsets.UTF_8);
            check(alertJsonText.contains("\"attack_type\":\"SYN Flood\"") && alertJsonText.contains("20 packet(s)"),
                "alert JSON has evidence");
        } finally {
            csv.delete();
            json.delete();
            alertCsv.delete();
            alertJson.delete();
        }

        // Replay engine path: load, play at a fast rate, confirm the alert arrives.
        CaptureEngine engine = new CaptureEngine();
        engine.setCaptureRate(20);
        engine.loadCapture(syn);
        engine.start();
        Thread.sleep(2500);
        engine.stop();
        check(engine.getTotalCaptured() > 20, "replay engine captured packets");
                check(engine.getThreatDetector().getAlertCount() == 1, "replay engine detected the SYN flood");

        Path cliOut = Files.createTempDirectory("packet-cli-");
        int cliExit = ReplayCli.run(new String[]{
            "--capture", "samples/syn-flood.pcap", "--out", cliOut.toString()});
        check(cliExit == 0, "headless CLI exits 0, got " + cliExit);
        check(Files.exists(cliOut.resolve("packets.csv")) && Files.exists(cliOut.resolve("alerts.csv")),
            "headless CLI writes CSV exports");
        check(Files.exists(cliOut.resolve("packets.json")) && Files.exists(cliOut.resolve("alerts.json")),
            "headless CLI writes JSON exports");
        String cliSummary = Files.readString(cliOut.resolve("summary.txt"), StandardCharsets.UTF_8);
                check(cliSummary.contains("Alerts: 1") && cliSummary.contains("20 packet(s)"),
                    "headless CLI summary has one alert with evidence");

                Path bundle = cliOut.resolve("case.zip");
                int bundleExit = ReplayCli.run(new String[]{
                    "--capture", "samples/syn-flood.pcap", "--out", cliOut.toString(),
                    "--bundle", bundle.toString()});
                check(bundleExit == 0, "headless CLI case bundle exits 0, got " + bundleExit);
                check(Files.exists(bundle), "headless CLI writes a case bundle");
                try (ZipFile zip = new ZipFile(bundle.toFile())) {
                    Set<String> entries = new java.util.HashSet<>();
                                var enumeration = zip.entries();
                                while (enumeration.hasMoreElements()) entries.add(enumeration.nextElement().getName());
                    check(entries.contains("capture/syn-flood.pcap"), "case bundle contains the capture");
                    check(entries.contains("packets.csv") && entries.contains("alerts.csv"),
                        "case bundle contains CSV exports");
                    check(entries.contains("view-packets.csv") && entries.contains("SHA256SUMS.txt"),
                        "case bundle contains the view export and checksums");
                }

        checkAttribution();
        checkApplicationInfo();
        checkMalformedInputs();
        checkDetectorSettingsRoundTrip();
        System.out.println("PASSED: " + passed + "  FAILED: " + failed);
        if (failed > 0) System.exit(1);
    }

    private static TCPPacket probe(int id, LocalDateTime timestamp) {
        return new TCPPacket(id, "10.0.0.50", "192.168.1.100", 60, new byte[60],
            40000, 80, true, false, false, false, 1, 65535, timestamp);
    }

    private static UDPPacket udpProbe(int id, LocalDateTime timestamp) {
        return new UDPPacket(id, "10.0.0.50", "192.168.1.100", 100, new byte[100],
            50000, 53000, 0, timestamp);
    }

    private static int alertsFor(String file) throws IOException {
        ThreatDetector detector = new Detector();
        for (Packet packet : PcapReader.read(Path.of(file))) detector.analyse(packet);
        return detector.getAlertCount();
    }

    private static boolean noAlerts(String file) throws IOException {
        return alertsFor(file) == 0;
    }

    private static void checkAttribution() throws IOException {
        List<Packet> httpPackets = PcapReader.read(Path.of("samples/http-keepalive.pcap"));
        TCPPacket clientAck = null;
        for (Packet packet : httpPackets) {
            if (packet instanceof TCPPacket tcp && tcp.getSourceIP().equals("192.168.1.100")
                && tcp.getSourcePort() == 40000 && tcp.getDestinationIP().equals("151.101.1.140")
                && tcp.getDestinationPort() == 80) { clientAck = tcp; break; }
        }
        check(clientAck != null, "HTTP sample has a client ACK packet for attribution");
        AttributionMatcher matcher = new AttributionMatcher(
            AttributionParser.parse(Path.of("samples/http-keepalive-attribution.tsv")));
        ProcessAttributionEvent clientEvent = clientAck == null ? null : matcher.match(clientAck);
        check(clientEvent != null && clientEvent.process().equals("chrome.exe"), "attribution matches client connection");
        check(clientEvent != null && clientEvent.pid() == 4242, "attribution includes PID");
        check(clientEvent != null && Boolean.FALSE.equals(clientEvent.vpn()), "attribution parses VPN flag false");
        if (clientAck != null) {
            ProcessAttributionEvent vpnEvent = new ProcessAttributionEvent(
                clientAck.getTimestamp().minusSeconds(1),
                clientAck.getTimestamp().plusSeconds(1),
                4242,
                "chrome.exe",
                "",
                "192.168.1.100",
                40000,
                "151.101.1.140",
                80,
                "TCP",
                Boolean.TRUE
            );
            ProcessAttributionEvent vpnMatch = new AttributionMatcher(List.of(vpnEvent)).match(clientAck);
            check(vpnMatch != null && Boolean.TRUE.equals(vpnMatch.vpn()), "VPN flag true parses through");
            check(AttributionMatcher.describe(vpnMatch).contains("[VPN]"), "VPN is displayed on the row/detail");
        }
        HTTPPacket response = httpPackets.stream().filter(p -> p instanceof HTTPPacket)
            .map(p -> (HTTPPacket) p).findFirst().orElse(null);
        ProcessAttributionEvent responseEvent = response == null ? null : matcher.match(response);
        check(responseEvent != null && responseEvent.process().equals("chrome.exe"),
            "attribution matches reverse-direction response");
        TCPPacket unrelated = new TCPPacket(1, "10.0.0.50", "192.168.1.100", 60, new byte[60],
            40000, 80, true, false, false, false, 1, 65535, LocalDateTime.of(2026, 1, 15, 11, 0, 0));
        check(matcher.match(unrelated) == null, "attribution does not match outside the event window");
        Path bad = Files.createTempFile("bad-attribution-", ".tsv");
        Files.writeString(bad, "only-two fields\n", StandardCharsets.UTF_8);
        boolean rejected = false;
        try { AttributionParser.parse(bad); } catch (IOException expected) { rejected = true; }
        check(rejected, "malformed attribution line is rejected");
        Files.deleteIfExists(bad);
        String sampleText = Files.readString(Path.of("samples/http-keepalive-attribution.tsv"), StandardCharsets.UTF_8);
        Path withHeader = Files.createTempFile("attribution-header-", ".tsv");
        Files.writeString(withHeader, "\uFEFFstart\tend\tpid\tprocess\timage\tlocalIp\tlocalPort\tremoteIp\tremotePort\tprotocol\tvpn\n" + sampleText, StandardCharsets.UTF_8);
        check(AttributionParser.parse(withHeader).size() == 6, "sampler BOM/header is ignored");
        Files.deleteIfExists(withHeader);
    }

    private static void checkApplicationInfo() throws IOException {
        ApplicationInfo syn = ApplicationInfo.from(probe(1, LocalDateTime.now()));
        check(syn.remoteApp().contains("HTTP / Web Browser"), "TCP app lookup maps port 80 to HTTP");
        check(syn.packetType().equals("TCP SYN"), "TCP packet type includes SYN");
        check(syn.localApp().contains("no process/PID"), "local app is explicitly unavailable in pcap replay");
        ApplicationInfo udp = ApplicationInfo.from(udpProbe(2, LocalDateTime.now()));
        check(udp.remoteApp().equals("Unknown App (UDP:53000)"), "unknown UDP port is not guessed");
        check(udp.packetType().equals("UDP"), "UDP packet type");
        List<Packet> httpPackets = PcapReader.read(Path.of("samples/http-keepalive.pcap"));
        HTTPPacket http = httpPackets.stream().filter(p -> p instanceof HTTPPacket)
            .map(p -> (HTTPPacket) p).findFirst().orElse(null);
        check(http != null, "HTTP keep-alive sample contains an HTTP packet");
        if (http != null) {
            ApplicationInfo info = ApplicationInfo.from(http);
            check(info.remoteApp().contains("HTTP / Web Browser"), "HTTP packet app includes web browser");
            check(info.packetType().startsWith("HTTP "), "HTTP packet type includes method/status");
        }
        List<Packet> dnsPackets = PcapReader.read(Path.of("samples/web-dns.pcap"));
        DNSPacket dns = dnsPackets.stream().filter(p -> p instanceof DNSPacket)
            .map(p -> (DNSPacket) p).findFirst().orElse(null);
        check(dns != null, "web/DNS sample contains a DNS packet");
        if (dns != null) {
            ApplicationInfo info = ApplicationInfo.from(dns);
            check(info.remoteApp().contains("DNS / Resolver"), "DNS packet app includes resolver");
            check(info.packetType().equals("DNS query") || info.packetType().equals("DNS response"), "DNS packet type");
        }
    }

    private static void checkMalformedInputs() throws IOException {
        ByteBuffer bytes = ByteBuffer.allocate(24 + 16 + 10).order(ByteOrder.LITTLE_ENDIAN);
        bytes.putInt(0xa1b2c3d4); bytes.putShort((short) 2); bytes.putShort((short) 4);
        bytes.putInt(0); bytes.putInt(0); bytes.putInt(65535); bytes.putInt(1);
        bytes.putInt(0); bytes.putInt(0); bytes.putInt(100); bytes.putInt(100);
        bytes.put(new byte[10]);
        Path pcap = Files.createTempFile("truncated-", ".pcap");
        Files.write(pcap, bytes.array());
        var pcapResult = PcapReader.readDetailed(pcap);
        check(pcapResult.skipped() > 0, "truncated pcap is counted as skipped, not fatal");
        Files.deleteIfExists(pcap);
        ByteBuffer ng = ByteBuffer.allocate(28).order(ByteOrder.BIG_ENDIAN);
        ng.putInt(0x0a0d0d0a); ng.putInt(28); ng.putInt(0x1a2b3c4d);
        ng.putShort((short) 1); ng.putShort((short) 0); ng.putLong(-1L);
        Path pcapng = Files.createTempFile("truncated-", ".pcapng");
        Files.write(pcapng, ng.array());
        var ngResult = PcapReader.readDetailed(pcapng);
        check(ngResult.skipped() > 0, "pcapng without an interface is counted as skipped");
        Files.deleteIfExists(pcapng);
    }

    private static void checkDetectorSettingsRoundTrip() throws IOException {
        ThreatDetector detector = new Detector();
        detector.setSynFloodThreshold(7);
        detector.setUdpFloodThreshold(8);
        detector.setIcmpFloodThreshold(9);
        detector.setHttpFloodThreshold(11);
        detector.setPortScanThreshold(12);
        detector.setTimeWindowSeconds(37);
        DetectorSettings settings = new DetectorSettings();
        settings.copyFrom(detector);
        Path file = Files.createTempFile("detector-settings-", ".properties");
        settings.save(file);
        DetectorSettings loaded = DetectorSettings.load(file);
        check(loaded.getSynFloodThreshold() == 7, "persisted SYN threshold");
        check(loaded.getUdpFloodThreshold() == 8, "persisted UDP threshold");
        check(loaded.getIcmpFloodThreshold() == 9, "persisted ICMP threshold");
        check(loaded.getHttpFloodThreshold() == 11, "persisted HTTP threshold");
        check(loaded.getPortScanThreshold() == 12, "persisted port-scan threshold");
        check(loaded.getTimeWindowSeconds() == 37, "persisted time window");
        Files.writeString(file, "synFloodThreshold=not-a-number", StandardCharsets.UTF_8);
        DetectorSettings fallback = DetectorSettings.load(file);
        check(fallback.getSynFloodThreshold() == 20, "malformed threshold falls back to default");
        Files.deleteIfExists(file);
    }

    private static final class Detector extends ThreatDetector {
    }

    private static void check(boolean condition, String message) {
        if (condition) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + message);
        }
    }
}