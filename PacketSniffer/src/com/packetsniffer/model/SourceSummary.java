package com.packetsniffer.model;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Groups packets into observed flows by source IP, destination IP, and protocol.
 * Used by the Sources view to show where traffic is coming from and going to.
 * This is descriptive grouping, not a judgment about intent or a process attribution.
 */
public final class SourceSummary {
    private record FlowKey(String sourceIP, String destinationIP, String protocol) {}

    private final List<SourceFlow> flows;

    private SourceSummary(List<SourceFlow> flows) {
        this.flows = flows;
    }

    public static SourceSummary from(List<Packet> packets) {
        Map<FlowKey, SourceFlow> byFlow = new LinkedHashMap<>();
        for (Packet packet : packets) {
            FlowKey key = new FlowKey(
                packet.getSourceIP(), packet.getDestinationIP(), packet.getProtocol());
            SourceFlow flow = byFlow.get(key);
            if (flow == null) {
                flow = SourceFlow.create(packet);
                byFlow.put(key, flow);
            } else {
                flow.add(packet);
            }
        }
        List<SourceFlow> sorted = new ArrayList<>(byFlow.values());
        sorted.sort(Comparator.comparingInt(SourceFlow::getPacketCount).reversed()
            .thenComparing(SourceFlow::getSourceIP)
            .thenComparing(SourceFlow::getDestinationIP)
            .thenComparing(SourceFlow::getProtocol));
        return new SourceSummary(List.copyOf(sorted));
    }

    public List<SourceFlow> flows() {
        return flows;
    }

    public int totalPackets() {
        int total = 0;
        for (SourceFlow flow : flows) total += flow.getPacketCount();
        return total;
    }
}