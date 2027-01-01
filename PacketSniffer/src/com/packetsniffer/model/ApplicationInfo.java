package com.packetsniffer.model;

import java.util.HashMap;
import java.util.Map;

/**
 * Best-effort application and packet-type classification for one packet.
 *
 * The capture contains IPs/ports/payload, not OS process IDs, so the local
 * process that sent a packet cannot be named from a pcap/pcapng replay. The
 * remote application is inferred from the protocol, well-known ports, HTTP Host,
 * and DNS query; unknown applications are labelled as such rather than guessed.
 */
public record ApplicationInfo(
    String localApp,
    String remoteApp,
    String packetType
) {
    private static final Map<Integer, String> APP_BY_PORT = new HashMap<>();

    static {
        APP_BY_PORT.put(20, "FTP / File Transfer");
        APP_BY_PORT.put(21, "FTP / File Transfer");
        APP_BY_PORT.put(22, "SSH / Terminal");
        APP_BY_PORT.put(25, "SMTP / Email Client");
        APP_BY_PORT.put(53, "DNS / Resolver");
        APP_BY_PORT.put(67, "DHCP / Network");
        APP_BY_PORT.put(68, "DHCP / Network");
        APP_BY_PORT.put(80, "HTTP / Web Browser");
        APP_BY_PORT.put(110, "POP3 / Email Client");
        APP_BY_PORT.put(143, "IMAP / Email Client");
        APP_BY_PORT.put(3306, "MySQL / Database");
        APP_BY_PORT.put(3389, "RDP / Remote Desktop");
        APP_BY_PORT.put(443, "HTTPS / Web Browser");
        APP_BY_PORT.put(5432, "PostgreSQL / Database");
        APP_BY_PORT.put(8080, "HTTP Alt / Dev Server");
    }

    public static ApplicationInfo from(Packet packet) {
        if (packet instanceof HTTPPacket http) {
            String app = http.getHost() == null || http.getHost().isBlank()
                ? "HTTP / Web Browser"
                : "HTTP / Web Browser (" + http.getHost() + ")";
            String type = http.isRequest()
                ? "HTTP " + http.getMethod()
                : "HTTP " + http.getStatusCode();
            return new ApplicationInfo(LOCAL_APP, app, type);
        }
        if (packet instanceof DNSPacket dns) {
            String app = "DNS / Resolver (" + dns.getQuery() + ")";
            return new ApplicationInfo(LOCAL_APP, app,
                dns.isResponse() ? "DNS response" : "DNS query");
        }
        if (packet instanceof TCPPacket tcp) {
            String app = appForPorts(tcp.getSourcePort(), tcp.getDestinationPort());
            if (app == null) app = "Unknown App (TCP:" + tcp.getDestinationPort() + ")";
            String flags = tcp.getFlags().trim();
            String type = flags.isEmpty() ? "TCP data" : "TCP " + flags;
            return new ApplicationInfo(LOCAL_APP, app, type);
        }
        if (packet instanceof UDPPacket udp) {
            String app = appForPorts(udp.getSourcePort(), udp.getDestinationPort());
            if (app == null) app = "Unknown App (UDP:" + udp.getDestinationPort() + ")";
            return new ApplicationInfo(LOCAL_APP, app, "UDP");
        }
        if (packet instanceof ICMPPacket icmp) {
            return new ApplicationInfo(LOCAL_APP, "Ping / Network Diagnostic",
                "ICMP " + icmp.getIcmpType().getDescription());
        }
        return new ApplicationInfo(LOCAL_APP, "Unknown", "Unknown");
    }

    private static String appForPorts(int sourcePort, int destinationPort) {
        String app = APP_BY_PORT.get(destinationPort);
        return app != null ? app : APP_BY_PORT.get(sourcePort);
    }

    private static final String LOCAL_APP =
        "unknown (pcap replay: no process/PID)";
}