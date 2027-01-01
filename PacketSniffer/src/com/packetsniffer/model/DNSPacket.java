package com.packetsniffer.model;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * UDP packet carrying a DNS message. It stays a UDPPacket for detector
 * counting and protocol filtering while adding DNS-specific detail.
 */
public class DNSPacket extends UDPPacket {
    private final boolean response;
    private final String query;
    private final List<String> answers;

    public DNSPacket(int id, String sourceIP, String destinationIP, int packetSize, byte[] rawData,
                     int sourcePort, int destinationPort, int dataLength, LocalDateTime timestamp,
                     boolean response, String query, List<String> answers) {
        super(id, sourceIP, destinationIP, packetSize, rawData, sourcePort, destinationPort, dataLength, timestamp);
        this.response = response;
        this.query = query == null ? "" : query;
        this.answers = answers == null ? List.of() : List.copyOf(answers);
    }

    public boolean isResponse() { return response; }
    public String getQuery() { return query; }
    public List<String> getAnswers() { return answers; }

    @Override
    public String getSummary() {
        String direction = response ? "response" : "query";
        return String.format("%s:%d → %s:%d | DNS %s | %s%s",
            getSourceIP(), getSourcePort(), getDestinationIP(), getDestinationPort(),
            direction, query, answers.isEmpty() ? "" : " | " + answers.size() + " answer(s)");
    }

    @Override
    public String getDetailInfo() {
        StringBuilder detail = new StringBuilder(super.getDetailInfo());
        detail.append("DNS         : ").append(response ? "response" : "query").append('\n');
        detail.append("Query       : ").append(query).append('\n');
        detail.append("Answers     : ").append(answers.isEmpty() ? "(none)" : String.join("; ", answers)).append('\n');
        return detail.toString();
    }
}