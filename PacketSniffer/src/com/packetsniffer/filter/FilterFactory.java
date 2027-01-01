package com.packetsniffer.filter;

import com.packetsniffer.model.Packet;
import com.packetsniffer.model.TCPPacket;
import com.packetsniffer.model.UDPPacket;
import java.util.List;

/**
 * Concrete filter implementations.
 *
 * OOP concepts demonstrated:
 * - Implementing interfaces: each class implements Filterable
 * - Composition: CompositeFilter holds a list of Filterable objects
 * - Strategy pattern: swap filters at runtime without changing calling code
 */

// ─── Filter by protocol name ────────────────────────────────────────────────
class ProtocolFilter implements Filterable {
    private final String protocol;

    public ProtocolFilter(String protocol) {
        this.protocol = protocol.toUpperCase();
    }

    @Override
    public boolean matches(Packet packet) {
        return packet.getProtocol().equalsIgnoreCase(protocol);
    }

    @Override
    public String getDescription() { return "Protocol = " + protocol; }
}

// ─── Filter by source or destination IP ─────────────────────────────────────
class IPFilter implements Filterable {
    private final String ip;

    public IPFilter(String ip) { this.ip = ip; }

    @Override
    public boolean matches(Packet packet) {
        return packet.getSourceIP().contains(ip) ||
               packet.getDestinationIP().contains(ip);
    }

    @Override
    public String getDescription() { return "IP contains " + ip; }
}

// ─── Filter by port number (TCP/UDP only) ───────────────────────────────────
class PortFilter implements Filterable {
    private final int port;

    public PortFilter(int port) { this.port = port; }

    @Override
    public boolean matches(Packet packet) {
        if (packet instanceof TCPPacket tcp) {
            return tcp.getSourcePort() == port || tcp.getDestinationPort() == port;
        }
        if (packet instanceof UDPPacket udp) {
            return udp.getSourcePort() == port || udp.getDestinationPort() == port;
        }
        return false;
    }

    @Override
    public String getDescription() { return "Port = " + port; }
}

// ─── Filter by minimum packet size ──────────────────────────────────────────
class SizeFilter implements Filterable {
    private final int minSize;
    private final int maxSize;

    public SizeFilter(int minSize, int maxSize) {
        this.minSize = minSize;
        this.maxSize = maxSize;
    }

    @Override
    public boolean matches(Packet packet) {
        return packet.getPacketSize() >= minSize &&
               packet.getPacketSize() <= maxSize;
    }

    @Override
    public String getDescription() {
        return String.format("Size %d–%d bytes", minSize, maxSize);
    }
}

// ─── Composite filter: AND logic across multiple filters ────────────────────
class CompositeFilter implements Filterable {
    private final List<Filterable> filters;

    public CompositeFilter(List<Filterable> filters) {
        this.filters = filters;
    }

    @Override
    public boolean matches(Packet packet) {
        // All filters must match (AND logic)
        return filters.stream().allMatch(f -> f.matches(packet));
    }

    @Override
    public String getDescription() {
        return filters.stream()
            .map(Filterable::getDescription)
            .reduce((a, b) -> a + " AND " + b)
            .orElse("No filters");
    }
}

// ─── Factory: creates filters without exposing concrete classes ──────────────
/**
 * FilterFactory provides static factory methods to create filter instances.
 * Calling code only depends on the Filterable interface — not concrete classes.
 */
public class FilterFactory {

    public static Filterable byProtocol(String protocol) {
        return new ProtocolFilter(protocol);
    }

    public static Filterable byIP(String ip) {
        return new IPFilter(ip);
    }

    public static Filterable byPort(int port) {
        return new PortFilter(port);
    }

    public static Filterable bySize(int minSize, int maxSize) {
        return new SizeFilter(minSize, maxSize);
    }

    public static Filterable byFlow(String sourceIP, String destinationIP, String protocol) {
        return new FlowFilter(sourceIP, destinationIP, protocol);
    }

    public static Filterable combined(List<Filterable> filters) {
        return new CompositeFilter(filters);
    }
}
