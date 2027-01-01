package com.packetsniffer.security;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/**
 * Loads and saves detector thresholds. Defaults are used when the file is
 * missing or malformed; an unreadable file never prevents the app starting.
 */
public final class DetectorSettings {
    private static final String DEFAULT_FILE = ".packet-sniffer-detector.properties";
    private int synFloodThreshold = 20;
    private int udpFloodThreshold = 30;
    private int icmpFloodThreshold = 15;
    private int httpFloodThreshold = 25;
    private int portScanThreshold = 10;
    private int timeWindowSeconds = 5;

    public DetectorSettings() {}

    public int getSynFloodThreshold() { return synFloodThreshold; }
    public int getUdpFloodThreshold() { return udpFloodThreshold; }
    public int getIcmpFloodThreshold() { return icmpFloodThreshold; }
    public int getHttpFloodThreshold() { return httpFloodThreshold; }
    public int getPortScanThreshold() { return portScanThreshold; }
    public int getTimeWindowSeconds() { return timeWindowSeconds; }

    public void applyTo(ThreatDetector detector) {
        detector.setSynFloodThreshold(synFloodThreshold);
        detector.setUdpFloodThreshold(udpFloodThreshold);
        detector.setIcmpFloodThreshold(icmpFloodThreshold);
        detector.setHttpFloodThreshold(httpFloodThreshold);
        detector.setPortScanThreshold(portScanThreshold);
        detector.setTimeWindowSeconds(timeWindowSeconds);
    }

    public void copyFrom(ThreatDetector detector) {
        synFloodThreshold = detector.getSynFloodThreshold();
        udpFloodThreshold = detector.getUdpFloodThreshold();
        icmpFloodThreshold = detector.getIcmpFloodThreshold();
        httpFloodThreshold = detector.getHttpFloodThreshold();
        portScanThreshold = detector.getPortScanThreshold();
        timeWindowSeconds = detector.getTimeWindowSeconds();
    }

    public static DetectorSettings loadOrDefault() {
        Path file = Path.of(System.getProperty("user.home"), DEFAULT_FILE);
        try {
            return load(file);
        } catch (IOException | RuntimeException e) {
            return new DetectorSettings();
        }
    }

    public static DetectorSettings load(Path file) throws IOException {
        DetectorSettings settings = new DetectorSettings();
        if (!Files.exists(file)) return settings;
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            props.load(in);
        }
        settings.synFloodThreshold = readInt(props, "synFloodThreshold", settings.synFloodThreshold);
        settings.udpFloodThreshold = readInt(props, "udpFloodThreshold", settings.udpFloodThreshold);
        settings.icmpFloodThreshold = readInt(props, "icmpFloodThreshold", settings.icmpFloodThreshold);
        settings.httpFloodThreshold = readInt(props, "httpFloodThreshold", settings.httpFloodThreshold);
        settings.portScanThreshold = readInt(props, "portScanThreshold", settings.portScanThreshold);
        settings.timeWindowSeconds = readInt(props, "timeWindowSeconds", settings.timeWindowSeconds);
        clamp(settings);
        return settings;
    }

    public void save(Path file) throws IOException {
        Properties props = new Properties();
        props.setProperty("synFloodThreshold", Integer.toString(synFloodThreshold));
        props.setProperty("udpFloodThreshold", Integer.toString(udpFloodThreshold));
        props.setProperty("icmpFloodThreshold", Integer.toString(icmpFloodThreshold));
        props.setProperty("httpFloodThreshold", Integer.toString(httpFloodThreshold));
        props.setProperty("portScanThreshold", Integer.toString(portScanThreshold));
        props.setProperty("timeWindowSeconds", Integer.toString(timeWindowSeconds));
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        try (OutputStream out = Files.newOutputStream(file)) {
            props.store(out, "Packet sniffer detector thresholds");
        }
    }

    public void saveDefault() throws IOException {
        save(Path.of(System.getProperty("user.home"), DEFAULT_FILE));
    }

    private static int readInt(Properties props, String key, int fallback) {
        String value = props.getProperty(key);
        if (value == null) return fallback;
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static void clamp(DetectorSettings settings) {
        settings.synFloodThreshold = Math.max(1, Math.min(500, settings.synFloodThreshold));
        settings.udpFloodThreshold = Math.max(1, Math.min(500, settings.udpFloodThreshold));
        settings.icmpFloodThreshold = Math.max(1, Math.min(500, settings.icmpFloodThreshold));
        settings.httpFloodThreshold = Math.max(1, Math.min(500, settings.httpFloodThreshold));
        settings.portScanThreshold = Math.max(1, Math.min(500, settings.portScanThreshold));
        settings.timeWindowSeconds = Math.max(1, Math.min(3600, settings.timeWindowSeconds));
    }
}