package com.packetsniffer.model;

import java.time.LocalDateTime;

/**
 * One observed flow: a source IP/destination IP/protocol group, with port
 * ranges and packet/byte totals. This is grouping for display, not attribution
 * of intent; a flow can be benign, scanning, flooding, or something else.
 */
public final class SourceFlow {
    private final String sourceIP;
    private final String destinationIP;
    private final String protocol;
    private int packetCount;
    private long totalBytes;
    private LocalDateTime firstTimestamp;
    private LocalDateTime lastTimestamp;
    private Integer sourcePortMin;
    private Integer sourcePortMax;
    private Integer destinationPortMin;
    private Integer destinationPortMax;

    private SourceFlow(String sourceIP, String destinationIP, String protocol) {
        this.sourceIP = sourceIP;
        this.destinationIP = destinationIP;
        this.protocol = protocol;
    }

    public static SourceFlow create(Packet packet) {
        SourceFlow flow = new SourceFlow(
            packet.getSourceIP(), packet.getDestinationIP(), packet.getProtocol());
        flow.add(packet);
        return flow;
    }

    public void add(Packet packet) {
        packetCount++;
        totalBytes += packet.getPacketSize();
        firstTimestamp = firstTimestamp == null || packet.getTimestamp().isBefore(firstTimestamp)
            ? packet.getTimestamp() : firstTimestamp;
        lastTimestamp = lastTimestamp == null || packet.getTimestamp().isAfter(lastTimestamp)
            ? packet.getTimestamp() : lastTimestamp;

        Integer sourcePort = sourcePort(packet);
        Integer destinationPort = destinationPort(packet);
        if (sourcePort != null) {
            sourcePortMin = sourcePortMin == null ? sourcePort : Math.min(sourcePortMin, sourcePort);
            sourcePortMax = sourcePortMax == null ? sourcePort : Math.max(sourcePortMax, sourcePort);
        }
        if (destinationPort != null) {
            destinationPortMin = destinationPortMin == null ? destinationPort
                : Math.min(destinationPortMin, destinationPort);
            destinationPortMax = destinationPortMax == null ? destinationPort
                : Math.max(destinationPortMax, destinationPort);
        }
    }

    private static Integer sourcePort(Packet packet) {
        if (packet instanceof TCPPacket tcp) return tcp.getSourcePort();
        if (packet instanceof UDPPacket udp) return udp.getSourcePort();
        return null;
    }

    private static Integer destinationPort(Packet packet) {
        if (packet instanceof TCPPacket tcp) return tcp.getDestinationPort();
        if (packet instanceof UDPPacket udp) return udp.getDestinationPort();
        return null;
    }

    public String getSourceIP() { return sourceIP; }
    public String getDestinationIP() { return destinationIP; }
    public String getProtocol() { return protocol; }
    public int getPacketCount() { return packetCount; }
    public long getTotalBytes() { return totalBytes; }
    public LocalDateTime getFirstTimestamp() { return firstTimestamp; }
    public LocalDateTime getLastTimestamp() { return lastTimestamp; }
    public Integer getSourcePortMin() { return sourcePortMin; }
    public Integer getSourcePortMax() { return sourcePortMax; }
    public Integer getDestinationPortMin() { return destinationPortMin; }
    public Integer getDestinationPortMax() { return destinationPortMax; }

    public String getSourcePortLabel() { return portLabel(sourcePortMin, sourcePortMax); }
    public String getDestinationPortLabel() { return portLabel(destinationPortMin, destinationPortMax); }

    private static String portLabel(Integer min, Integer max) {
        if (min == null) return "n/a";
        if (min.equals(max)) return min.toString();
        return min + "-" + max;
    }
}