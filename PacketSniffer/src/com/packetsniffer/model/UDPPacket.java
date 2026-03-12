package com.packetsniffer.model;

/**
 * Represents a UDP (User Datagram Protocol) packet.
 *
 * OOP concepts demonstrated:
 * - Inheritance: extends Packet
 * - Polymorphism: overrides abstract methods with UDP-specific behaviour
 */
public class UDPPacket extends Packet {

    private final int sourcePort;
    private final int destinationPort;
    private final int dataLength;

    public UDPPacket(int id, String sourceIP, String destinationIP,
                     int packetSize, byte[] rawData,
                     int sourcePort, int destinationPort, int dataLength) {
        super(id, sourceIP, destinationIP, packetSize, rawData);
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.dataLength = dataLength;
    }

    @Override
    public String getProtocol() { return "UDP"; }

    @Override
    public String getSummary() {
        return String.format("%s:%d → %s:%d | data: %d bytes",
            getSourceIP(), sourcePort,
            getDestinationIP(), destinationPort,
            dataLength);
    }

    @Override
    public String getDetailInfo() {
        return String.format(
            "Protocol   : UDP\n" +
            "Source     : %s:%d\n" +
            "Destination: %s:%d\n" +
            "Data Length: %d bytes\n" +
            "Packet Size: %d bytes",
            getSourceIP(), sourcePort,
            getDestinationIP(), destinationPort,
            dataLength, getPacketSize()
        );
    }

    public int getSourcePort()      { return sourcePort; }
    public int getDestinationPort() { return destinationPort; }
    public int getDataLength()      { return dataLength; }
}
