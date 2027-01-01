package com.packetsniffer.model;

import java.time.LocalDateTime;

/**
 * Represents an ICMP (Internet Control Message Protocol) packet.
 * ICMP is used for ping, traceroute, and network diagnostics.
 *
 * OOP concepts demonstrated:
 * - Inheritance: extends Packet
 * - Enum usage for ICMP types
 */
public class ICMPPacket extends Packet {

    public enum ICMPType {
        ECHO_REQUEST("Echo Request (Ping)"),
        ECHO_REPLY("Echo Reply"),
        DESTINATION_UNREACHABLE("Destination Unreachable"),
        TIME_EXCEEDED("Time Exceeded"),
        UNKNOWN("Unknown");

        private final String description;

        ICMPType(String description) { this.description = description; }

        public String getDescription() { return description; }
    }

    private final ICMPType icmpType;
    private final int typeCode;
    private final int checksum;

    public ICMPPacket(int id, String sourceIP, String destinationIP,
                          int packetSize, byte[] rawData,
                          ICMPType icmpType, int typeCode, int checksum) {
            this(id, sourceIP, destinationIP, packetSize, rawData,
                 icmpType, typeCode, checksum, LocalDateTime.now());
        }

        public ICMPPacket(int id, String sourceIP, String destinationIP,
                          int packetSize, byte[] rawData,
                          ICMPType icmpType, int typeCode, int checksum,
                          LocalDateTime timestamp) {
            super(id, sourceIP, destinationIP, packetSize, rawData, timestamp);
        this.icmpType = icmpType;
        this.typeCode = typeCode;
        this.checksum = checksum;
    }

    @Override
    public String getProtocol() { return "ICMP"; }

    @Override
    public String getSummary() {
        return String.format("%s → %s | %s",
            getSourceIP(), getDestinationIP(), icmpType.getDescription());
    }

    @Override
    public String getDetailInfo() {
        return String.format(
            "Protocol   : ICMP\n" +
            "Source     : %s\n" +
            "Destination: %s\n" +
            "Type       : %s\n" +
            "Type Code  : %d\n" +
            "Checksum   : 0x%04X\n" +
            "Packet Size: %d bytes",
            getSourceIP(), getDestinationIP(),
            icmpType.getDescription(), typeCode,
            checksum, getPacketSize()
        );
    }

    public ICMPType getIcmpType() { return icmpType; }
    public int getTypeCode()      { return typeCode; }
    public int getChecksum()      { return checksum; }
}
