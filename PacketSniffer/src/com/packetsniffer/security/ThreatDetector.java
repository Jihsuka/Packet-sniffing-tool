package com.packetsniffer.security;

import com.packetsniffer.model.*;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * Core security engine that analyses packets in real time to detect
 * DoS attacks, packet flooding, port scans, and suspicious behaviour.
 *
 * Detection methods:
 *  - SYN Flood: > threshold SYN packets from one IP within the time window
 *  - UDP Flood: > threshold UDP packets from one IP within the time window
 *  - ICMP Flood: > threshold ICMP Echo Requests from one IP
 *  - HTTP Flood: > threshold HTTP requests from one IP
 *  - Port Scan:  > threshold unique destination ports from one IP
 *  - Oversized Packet: packet size > 1500 bytes (exceeds standard Ethernet MTU)
 *  - IP Spoofing: source IP falls in reserved/private ranges on public traffic
 *
 * OOP concepts demonstrated:
 * - Encapsulation: all detection state hidden; only analyse() is public
 * - Observer pattern: listeners notified when a threat is detected
 * - ConcurrentHashMap: thread-safe tracking of per-IP counters
 * - Inner record class: IpStats groups counters per source IP
 */
public class ThreatDetector {

    // ── Detection thresholds (tunable) ────────────────────────────────────
    private int synFloodThreshold   = 20;  // SYN packets per window
    private int udpFloodThreshold   = 30;  // UDP packets per window
    private int icmpFloodThreshold  = 15;  // ICMP packets per window
    private int httpFloodThreshold  = 25;  // HTTP requests per window
    private int portScanThreshold   = 10;  // Unique ports per window
    private int timeWindowSeconds   = 5;   // Detection window in seconds
    private int maxPacketSize       = 1500;// MTU threshold (bytes)

    // ── Blocked IP list ────────────────────────────────────────────────────
    private final Set<String> blockedIPs = Collections.synchronizedSet(new HashSet<>());

    // ── Per-IP tracking ────────────────────────────────────────────────────
    private final Map<String, IpStats> ipStatsMap = new ConcurrentHashMap<>();

    // ── Alert history ──────────────────────────────────────────────────────
    private final List<ThreatAlert> alertHistory = Collections.synchronizedList(new ArrayList<>());

    // ── Listeners (Observer pattern) ───────────────────────────────────────
    private final List<Consumer<ThreatAlert>> alertListeners = new ArrayList<>();

    // ── Inner class: per-IP statistics ────────────────────────────────────
    private static class IpStats {
        int synCount   = 0;
        int udpCount   = 0;
        int icmpCount  = 0;
        int httpCount  = 0;
        final Set<Integer> uniquePorts = new HashSet<>();
        LocalDateTime windowStart = LocalDateTime.now();

        /** Reset all counters and start a new time window */
        void reset() {
            synCount  = 0;
            udpCount  = 0;
            icmpCount = 0;
            httpCount = 0;
            uniquePorts.clear();
            windowStart = LocalDateTime.now();
        }

        /** Returns true if the current time window has expired */
        boolean isWindowExpired(int windowSeconds) {
            return ChronoUnit.SECONDS.between(windowStart, LocalDateTime.now()) >= windowSeconds;
        }
    }

    // ── Observer management ───────────────────────────────────────────────

    public void addAlertListener(Consumer<ThreatAlert> listener) {
        alertListeners.add(listener);
    }

    private void fireAlert(ThreatAlert alert) {
        alertHistory.add(alert);
        alertListeners.forEach(l -> l.accept(alert));
    }

    // ── Main analysis method ──────────────────────────────────────────────

    /**
     * Analyses a packet for threats. Called for every packet captured.
     * Returns true if the packet is safe, false if it should be blocked.
     */
    public boolean analyse(Packet packet) {
        String srcIP = packet.getSourceIP();

        // Immediately drop packets from blocked IPs
        if (blockedIPs.contains(srcIP)) {
            return false; // blocked
        }

        // Get or create per-IP stats
        IpStats stats = ipStatsMap.computeIfAbsent(srcIP, k -> new IpStats());

        // Reset window if expired
        if (stats.isWindowExpired(timeWindowSeconds)) {
            stats.reset();
        }

        // Run all detectors
        checkOversizedPacket(packet);
        checkIPSpoofing(packet);

        if (packet instanceof TCPPacket tcp) {
            checkSynFlood(tcp, stats);
            checkPortScan(tcp, stats, srcIP);
        } else if (packet instanceof UDPPacket udp) {
            checkUdpFlood(udp, stats, srcIP);
            checkPortScan(udp.getDestinationPort(), stats, srcIP);
        } else if (packet instanceof ICMPPacket icmp) {
            checkIcmpFlood(icmp, stats, srcIP);
        }

        if (packet instanceof HTTPPacket http) {
            checkHttpFlood(http, stats, srcIP);
        }

        // If IP was blocked during this analysis, return false
        return !blockedIPs.contains(srcIP);
    }

    // ── Individual detectors ──────────────────────────────────────────────

    private void checkSynFlood(TCPPacket tcp, IpStats stats) {
        if (!tcp.isSyn()) return;
        stats.synCount++;

        if (stats.synCount >= synFloodThreshold) {
            String srcIP = tcp.getSourceIP();
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.SYN_FLOOD,
                ThreatLevel.CRITICAL,
                srcIP,
                String.format("%d SYN packets in %ds window", stats.synCount, timeWindowSeconds),
                tcp
            );
            blockIP(srcIP, alert);
            stats.reset();
        }
    }

    private void checkUdpFlood(UDPPacket udp, IpStats stats, String srcIP) {
        stats.udpCount++;

        if (stats.udpCount >= udpFloodThreshold) {
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.UDP_FLOOD,
                ThreatLevel.HIGH,
                srcIP,
                String.format("%d UDP packets in %ds window", stats.udpCount, timeWindowSeconds),
                udp
            );
            blockIP(srcIP, alert);
            stats.reset();
        }
    }

    private void checkIcmpFlood(ICMPPacket icmp, IpStats stats, String srcIP) {
        if (icmp.getIcmpType() != ICMPPacket.ICMPType.ECHO_REQUEST) return;
        stats.icmpCount++;

        if (stats.icmpCount >= icmpFloodThreshold) {
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.ICMP_FLOOD,
                ThreatLevel.HIGH,
                srcIP,
                String.format("%d ICMP Echo Requests in %ds window", stats.icmpCount, timeWindowSeconds),
                icmp
            );
            blockIP(srcIP, alert);
            stats.reset();
        }
    }

    private void checkHttpFlood(HTTPPacket http, IpStats stats, String srcIP) {
        if (!http.isRequest()) return;
        stats.httpCount++;

        if (stats.httpCount >= httpFloodThreshold) {
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.HTTP_FLOOD,
                ThreatLevel.HIGH,
                srcIP,
                String.format("%d HTTP requests in %ds window", stats.httpCount, timeWindowSeconds),
                http
            );
            blockIP(srcIP, alert);
            stats.reset();
        }
    }

    private void checkPortScan(TCPPacket tcp, IpStats stats, String srcIP) {
        checkPortScan(tcp.getDestinationPort(), stats, srcIP);
    }

    private void checkPortScan(int destPort, IpStats stats, String srcIP) {
        stats.uniquePorts.add(destPort);

        if (stats.uniquePorts.size() >= portScanThreshold) {
            // Raise alert but don't auto-block — port scans are suspicious, not always malicious
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.PORT_SCAN,
                ThreatLevel.MEDIUM,
                srcIP,
                String.format("%d unique ports probed in %ds window: %s",
                    stats.uniquePorts.size(), timeWindowSeconds,
                    stats.uniquePorts.toString()),
                null
            );
            fireAlert(alert);
            stats.uniquePorts.clear(); // reset so we don't spam alerts
        }
    }

    private void checkOversizedPacket(Packet packet) {
        if (packet.getPacketSize() > maxPacketSize) {
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.LARGE_PACKET,
                ThreatLevel.LOW,
                packet.getSourceIP(),
                String.format("Packet size %d bytes exceeds MTU of %d", packet.getPacketSize(), maxPacketSize),
                packet
            );
            fireAlert(alert);
        }
    }

    private void checkIPSpoofing(Packet packet) {
        String src = packet.getSourceIP();
        // Flag if source IP is a loopback or link-local address on non-local traffic
        if (src.startsWith("127.") || src.startsWith("169.254.") || src.equals("0.0.0.0")) {
            ThreatAlert alert = new ThreatAlert(
                ThreatAlert.AttackType.IP_SPOOFING,
                ThreatLevel.MEDIUM,
                src,
                "Source IP is reserved/loopback — possible spoofed packet",
                packet
            );
            fireAlert(alert);
        }
    }

    // ── Block management ──────────────────────────────────────────────────

    private void blockIP(String ip, ThreatAlert alert) {
        blockedIPs.add(ip);
        alert.markBlocked();
        fireAlert(alert);
    }

    public void unblockIP(String ip) {
        blockedIPs.remove(ip);
        ipStatsMap.remove(ip);
    }

    public void unblockAll() {
        blockedIPs.clear();
        ipStatsMap.clear();
    }

    // ── Getters ────────────────────────────────────────────────────────────

    public Set<String> getBlockedIPs()          { return Collections.unmodifiableSet(blockedIPs); }
    public List<ThreatAlert> getAlertHistory()  { return Collections.unmodifiableList(alertHistory); }
    public int getAlertCount()                  { return alertHistory.size(); }
    public int getBlockedCount()                { return blockedIPs.size(); }

    // ── Threshold setters (for GUI controls) ──────────────────────────────

    public void setSynFloodThreshold(int v)  { this.synFloodThreshold = v; }
    public void setUdpFloodThreshold(int v)  { this.udpFloodThreshold = v; }
    public void setIcmpFloodThreshold(int v) { this.icmpFloodThreshold = v; }
    public void setHttpFloodThreshold(int v) { this.httpFloodThreshold = v; }
    public void setPortScanThreshold(int v)  { this.portScanThreshold = v; }
    public void setTimeWindowSeconds(int v)  { this.timeWindowSeconds = v; }

    public int getSynFloodThreshold()  { return synFloodThreshold; }
    public int getUdpFloodThreshold()  { return udpFloodThreshold; }
    public int getIcmpFloodThreshold() { return icmpFloodThreshold; }
    public int getHttpFloodThreshold() { return httpFloodThreshold; }
    public int getPortScanThreshold()  { return portScanThreshold; }
    public int getTimeWindowSeconds()  { return timeWindowSeconds; }
}
