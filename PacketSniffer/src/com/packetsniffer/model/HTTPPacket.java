package com.packetsniffer.model;

import java.time.LocalDateTime;

/**
 * Represents an HTTP packet — a TCP packet carrying HTTP application data.
 *
 * OOP concepts demonstrated:
 * - Multi-level inheritance: HTTPPacket → TCPPacket → Packet
 * - Method overriding at multiple levels
 */
public class HTTPPacket extends TCPPacket {

    public enum HttpMethod { GET, POST, PUT, DELETE, HEAD, OPTIONS, UNKNOWN }

    private final HttpMethod method;
    private final String host;
    private final String path;
    private final int statusCode;    // 0 if this is a request, not a response
    private final boolean isRequest; // true = HTTP request, false = HTTP response

    public HTTPPacket(int id, String sourceIP, String destinationIP,
                          int packetSize, byte[] rawData,
                          int sourcePort, int destinationPort,
                          boolean syn, boolean ack, boolean fin, boolean rst,
                          int sequenceNumber, int windowSize,
                          HttpMethod method, String host, String path,
                          int statusCode, boolean isRequest) {
            this(id, sourceIP, destinationIP, packetSize, rawData,
                 sourcePort, destinationPort, syn, ack, fin, rst,
                 sequenceNumber, windowSize, method, host, path,
                 statusCode, isRequest, LocalDateTime.now());
        }

        public HTTPPacket(int id, String sourceIP, String destinationIP,
                          int packetSize, byte[] rawData,
                          int sourcePort, int destinationPort,
                          boolean syn, boolean ack, boolean fin, boolean rst,
                          int sequenceNumber, int windowSize,
                          HttpMethod method, String host, String path,
                          int statusCode, boolean isRequest,
                          LocalDateTime timestamp) {
            super(id, sourceIP, destinationIP, packetSize, rawData,
                  sourcePort, destinationPort, syn, ack, fin, rst,
                  sequenceNumber, windowSize, timestamp);
        this.method = method;
        this.host = host;
        this.path = path;
        this.statusCode = statusCode;
        this.isRequest = isRequest;
    }

    @Override
    public String getProtocol() { return "HTTP"; }

    @Override
    public String getSummary() {
        if (isRequest) {
            return String.format("%s %s%s (%s → %s)",
                method, host, path, getSourceIP(), getDestinationIP());
        } else {
            return String.format("HTTP %d (%s → %s)",
                statusCode, getSourceIP(), getDestinationIP());
        }
    }

    @Override
    public String getDetailInfo() {
        if (isRequest) {
            return String.format(
                "Protocol   : HTTP (over TCP)\n" +
                "Type       : Request\n" +
                "Method     : %s\n" +
                "Host       : %s\n" +
                "Path       : %s\n" +
                "Source     : %s:%d\n" +
                "Destination: %s:%d\n" +
                "TCP Flags  : %s\n" +
                "Packet Size: %d bytes",
                method, host, path,
                getSourceIP(), getSourcePort(),
                getDestinationIP(), getDestinationPort(),
                getFlags(), getPacketSize()
            );
        } else {
            return String.format(
                "Protocol   : HTTP (over TCP)\n" +
                "Type       : Response\n" +
                "Status     : %d %s\n" +
                "Source     : %s:%d\n" +
                "Destination: %s:%d\n" +
                "TCP Flags  : %s\n" +
                "Packet Size: %d bytes",
                statusCode, getStatusText(),
                getSourceIP(), getSourcePort(),
                getDestinationIP(), getDestinationPort(),
                getFlags(), getPacketSize()
            );
        }
    }

    private String getStatusText() {
        return switch (statusCode) {
            case 200 -> "OK";
            case 301 -> "Moved Permanently";
            case 302 -> "Found";
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 500 -> "Internal Server Error";
            default  -> "Unknown";
        };
    }

    public HttpMethod getMethod()  { return method; }
    public String getHost()        { return host; }
    public String getPath()        { return path; }
    public int getStatusCode()     { return statusCode; }
    public boolean isRequest()     { return isRequest; }
}
