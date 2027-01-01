package com.packetsniffer.model;

import java.util.List;

/**
 * Matches packets to process-attribution events using endpoint pair and time.
 * Either direction of the same connection matches; this is intentional for
 * request/response captures. Overlapping events choose the most specific
 * (latest start, then shortest window).
 */
public final class AttributionMatcher {
    private final List<ProcessAttributionEvent> events;

    public AttributionMatcher(List<ProcessAttributionEvent> events) {
        this.events = List.copyOf(events);
    }

    public static AttributionMatcher empty() {
        return new AttributionMatcher(List.of());
    }

    public ProcessAttributionEvent match(Packet packet) {
        String protocol = protocolFor(packet);
        ProcessAttributionEvent best = null;
        for (ProcessAttributionEvent event : events) {
            if (!event.protocol().equalsIgnoreCase(protocol)) continue;
            if (!event.localIp().equals(packet.getSourceIP())
                && !event.localIp().equals(packet.getDestinationIP())) continue;

            boolean localIsSource = event.localIp().equals(packet.getSourceIP());
            int localPort = localIsSource
                ? sourcePort(packet) : destinationPort(packet);
            int remotePort = localIsSource
                ? destinationPort(packet) : sourcePort(packet);
            String remoteIp = localIsSource
                ? packet.getDestinationIP() : packet.getSourceIP();
            if (localPort < 0 || remotePort < 0) continue;
            if (event.localPort() != localPort || event.remotePort() != remotePort) continue;
            if (event.remoteIp() == null || !event.remoteIp().equals(remoteIp)) continue;
            if (packet.getTimestamp().isBefore(event.start()) || packet.getTimestamp().isAfter(event.end())) continue;

            if (best == null || event.start().isAfter(best.start())
                || (event.start().isEqual(best.start()) && event.end().isBefore(best.end()))) {
                best = event;
            }
        }
        return best;
    }

    public static String describe(ProcessAttributionEvent event) {
        if (event == null) return "unknown (no matching attribution event)";
        String image = event.image() == null || event.image().isBlank() ? "" : " (" + event.image() + ")";
        String vpn = Boolean.TRUE.equals(event.vpn()) ? " [VPN]" : "";
        return event.process() + " (PID " + event.pid() + ")" + image + vpn;
    }

    private static String protocolFor(Packet packet) {
        if (packet instanceof HTTPPacket) return "TCP";
        if (packet instanceof DNSPacket) return "UDP";
        return packet.getProtocol().toUpperCase();
    }

    private static int sourcePort(Packet packet) {
        if (packet instanceof TCPPacket tcp) return tcp.getSourcePort();
        if (packet instanceof UDPPacket udp) return udp.getSourcePort();
        return -1;
    }

    private static int destinationPort(Packet packet) {
        if (packet instanceof TCPPacket tcp) return tcp.getDestinationPort();
        if (packet instanceof UDPPacket udp) return udp.getDestinationPort();
        return -1;
    }
}