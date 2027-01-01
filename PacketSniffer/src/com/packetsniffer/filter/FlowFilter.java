package com.packetsniffer.filter;

import com.packetsniffer.model.Packet;

/** Exact source/destination/protocol filter used by the Sources tab. */
public final class FlowFilter implements Filterable {
    private final String sourceIP;
    private final String destinationIP;
    private final String protocol;

    public FlowFilter(String sourceIP, String destinationIP, String protocol) {
        this.sourceIP = sourceIP;
        this.destinationIP = destinationIP;
        this.protocol = protocol;
    }

    @Override
    public boolean matches(Packet packet) {
        return packet.getSourceIP().equals(sourceIP)
            && packet.getDestinationIP().equals(destinationIP)
            && packet.getProtocol().equalsIgnoreCase(protocol);
    }

    @Override
    public String getDescription() {
        return "Flow " + sourceIP + " -> " + destinationIP + " (" + protocol + ")";
    }
}
