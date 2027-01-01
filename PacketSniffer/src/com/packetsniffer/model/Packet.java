package com.packetsniffer.model;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Abstract base class representing a network packet.
 *
 * OOP concepts demonstrated:
 * - Abstract class: cannot be instantiated directly
 * - Encapsulation: all fields are private, accessed via getters
 * - Abstraction: subclasses must implement getProtocol() and getSummary()
 * - Template method pattern: toString() uses abstract methods
 */
public abstract class Packet {

    // --- Encapsulated fields ---
    private final int id;
    private final String sourceIP;
    private final String destinationIP;
    private final int packetSize;       // bytes
    private final LocalDateTime timestamp;
    private final byte[] rawData;

    private static final DateTimeFormatter FORMATTER =
        DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    // --- Constructor ---
    public Packet(int id, String sourceIP, String destinationIP,
                      int packetSize, byte[] rawData) {
            this(id, sourceIP, destinationIP, packetSize, rawData, LocalDateTime.now());
        }

        protected Packet(int id, String sourceIP, String destinationIP,
                         int packetSize, byte[] rawData, LocalDateTime timestamp) {
            if (sourceIP == null || sourceIP.isBlank())
                throw new IllegalArgumentException("Source IP cannot be empty");
            if (destinationIP == null || destinationIP.isBlank())
                throw new IllegalArgumentException("Destination IP cannot be empty");
            if (packetSize < 0)
                throw new IllegalArgumentException("Packet size cannot be negative");

            this.id = id;
            this.sourceIP = sourceIP;
            this.destinationIP = destinationIP;
            this.packetSize = packetSize;
            this.rawData = rawData != null ? rawData.clone() : new byte[0];
            this.timestamp = timestamp != null ? timestamp : LocalDateTime.now();
        }

    // --- Abstract methods (subclasses MUST implement) ---

    /** Returns the protocol name e.g. "TCP", "UDP", "ICMP" */
    public abstract String getProtocol();

    /** Returns a human-readable one-line summary of this packet */
    public abstract String getSummary();

    /** Returns the protocol-specific detail string for the detail panel */
    public abstract String getDetailInfo();

    // --- Concrete getters (encapsulation) ---

    public int getId()                  { return id; }
    public String getSourceIP()         { return sourceIP; }
    public String getDestinationIP()    { return destinationIP; }
    public int getPacketSize()          { return packetSize; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getFormattedTime()    { return timestamp.format(FORMATTER); }

    /** Returns a defensive copy of raw data */
    public byte[] getRawData()          { return rawData.clone(); }

    // --- Template method: uses abstract getProtocol() and getSummary() ---
    @Override
    public String toString() {
        return String.format("[%s] #%d | %-6s | %s → %s | %d bytes | %s",
            getFormattedTime(), id, getProtocol(),
            sourceIP, destinationIP, packetSize, getSummary());
    }
}
