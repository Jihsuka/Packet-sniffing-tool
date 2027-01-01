package com.packetsniffer.model;

import java.time.LocalDateTime;

/**
 * Represents a TCP (Transmission Control Protocol) packet.
 *
 * OOP concepts demonstrated:
 * - Inheritance: extends Packet
 * - Polymorphism: overrides getProtocol(), getSummary(), getDetailInfo()
 * - Encapsulation: TCP-specific fields (ports, flags) are private
 */
public class TCPPacket extends Packet {

    // TCP-specific fields
    private final int sourcePort;
    private final int destinationPort;
    private final boolean synFlag;
    private final boolean ackFlag;
    private final boolean finFlag;
    private final boolean rstFlag;
    private final int sequenceNumber;
    private final int windowSize;

    public TCPPacket(int id, String sourceIP, String destinationIP,
                         int packetSize, byte[] rawData,
                         int sourcePort, int destinationPort,
                         boolean syn, boolean ack, boolean fin, boolean rst,
                         int sequenceNumber, int windowSize) {
            this(id, sourceIP, destinationIP, packetSize, rawData,
                 sourcePort, destinationPort, syn, ack, fin, rst,
                 sequenceNumber, windowSize, LocalDateTime.now());
        }

        public TCPPacket(int id, String sourceIP, String destinationIP,
                         int packetSize, byte[] rawData,
                         int sourcePort, int destinationPort,
                         boolean syn, boolean ack, boolean fin, boolean rst,
                         int sequenceNumber, int windowSize, LocalDateTime timestamp) {
            super(id, sourceIP, destinationIP, packetSize, rawData, timestamp);
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.synFlag = syn;
        this.ackFlag = ack;
        this.finFlag = fin;
        this.rstFlag = rst;
        this.sequenceNumber = sequenceNumber;
        this.windowSize = windowSize;
    }

    // --- Polymorphic overrides ---

    @Override
    public String getProtocol() {
        return "TCP";
    }

    @Override
    public String getSummary() {
        return String.format("%s:%d → %s:%d [%s]",
            getSourceIP(), sourcePort,
            getDestinationIP(), destinationPort,
            getFlags());
    }

    @Override
    public String getDetailInfo() {
        return String.format(
            "Protocol   : TCP\n" +
            "Source     : %s:%d\n" +
            "Destination: %s:%d\n" +
            "Flags      : %s\n" +
            "Seq Number : %d\n" +
            "Window Size: %d bytes\n" +
            "Packet Size: %d bytes",
            getSourceIP(), sourcePort,
            getDestinationIP(), destinationPort,
            getFlags(), sequenceNumber, windowSize, getPacketSize()
        );
    }

    // --- TCP-specific getters ---
    public int getSourcePort()      { return sourcePort; }
    public int getDestinationPort() { return destinationPort; }
    public boolean isSyn()          { return synFlag; }
    public boolean isAck()          { return ackFlag; }
    public boolean isFin()          { return finFlag; }
    public boolean isRst()          { return rstFlag; }

    /** Returns a compact flags string e.g. "SYN ACK" */
    public String getFlags() {
        StringBuilder sb = new StringBuilder();
        if (synFlag) sb.append("SYN ");
        if (ackFlag) sb.append("ACK ");
        if (finFlag) sb.append("FIN ");
        if (rstFlag) sb.append("RST ");
        return sb.length() > 0 ? sb.toString().trim() : "NONE";
    }

    /** Checks if this is a handshake packet (SYN or SYN-ACK) */
    public boolean isHandshake() {
        return synFlag;
    }
}
