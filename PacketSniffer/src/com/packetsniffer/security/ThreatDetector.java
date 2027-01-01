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

    // ── Blocked / allowed IP lists ────────────────────────────────────────────
        private final Set<String> blockedIPs = Collections.synchronizedSet(new HashSet<>());
        private final Set<String> allowedIPs = Collections.synchronizedSet(new HashSet<>());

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
                void reset(LocalDateTime at) {
                    synCount  = 0;
                    udpCount  = 0;
                    icmpCount = 0;
                    httpCount = 0;
                    uniquePorts.clear();
                    windowStart = at;
                }

                /** Returns true if the current time window has expired */
                boolean isWindowExpired(int windowSeconds, LocalDateTime at) {
                    return ChronoUnit.SECONDS.between(windowStart, at) >= windowSeconds;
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
            LocalDateTime at = packet.getTimestamp();

            // Respect allowlist entries: they are informational, never blocked.
            if (allowedIPs.contains(srcIP)) return true;

            // Immediately drop packets from blocked IPs
            if (blockedIPs.contains(srcIP)) {
                return false; // blocked
            }

            // Get or create per-IP stats
            IpStats stats = ipStatsMap.computeIfAbsent(srcIP, k -> new IpStats());

            // Reset window if expired
            if (stats.isWindowExpired(timeWindowSeconds, at)) {
                stats.reset(at);
            }

            // Run all detectors
            checkOversizedPacket(packet);
            checkIPSpoofing(packet);

            if (packet instanceof TCPPacket tcp) {
                checkSynFlood(tcp, stats, at);
                checkPortScan(tcp, stats, srcIP, at);
            } else if (packet instanceof UDPPacket udp) {
                checkUdpFlood(udp, stats, srcIP, at);
                checkPortScan(udp, stats, srcIP, at);
            } else if (packet instanceof ICMPPacket icmp) {
                checkIcmpFlood(icmp, stats, srcIP, at);
            }

            if (packet instanceof HTTPPacket http) {
                checkHttpFlood(http, stats, srcIP, at);
            }

            // If IP was blocked during this analysis, return false
            return !blockedIPs.contains(srcIP);
        }

    // ── Individual detectors ──────────────────────────────────────────────

    private void checkSynFlood(TCPPacket tcp, IpStats stats, LocalDateTime at) {
            if (!tcp.isSyn()) return;
            stats.synCount++;

            if (stats.synCount >= synFloodThreshold) {
                String srcIP = tcp.getSourceIP();
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.SYN_FLOOD,
                    ThreatLevel.CRITICAL,
                    srcIP,
                    String.format("%d SYN packets in %ds window", stats.synCount, timeWindowSeconds),
                    stats.synCount, timeWindowSeconds,
                    tcp.getDestinationIP(), tcp.getSourcePort(), tcp.getDestinationPort(),
                    tcp
                );
                fireAlert(alert);
                stats.reset(at);
            }
        }

        private void checkUdpFlood(UDPPacket udp, IpStats stats, String srcIP, LocalDateTime at) {
            stats.udpCount++;

            if (stats.udpCount >= udpFloodThreshold) {
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.UDP_FLOOD,
                    ThreatLevel.HIGH,
                    srcIP,
                    String.format("%d UDP packets in %ds window", stats.udpCount, timeWindowSeconds),
                    stats.udpCount, timeWindowSeconds,
                    udp.getDestinationIP(), udp.getSourcePort(), udp.getDestinationPort(),
                    udp
                );
                fireAlert(alert);
                stats.reset(at);
            }
        }

        private void checkIcmpFlood(ICMPPacket icmp, IpStats stats, String srcIP, LocalDateTime at) {
            if (icmp.getIcmpType() != ICMPPacket.ICMPType.ECHO_REQUEST) return;
            stats.icmpCount++;

            if (stats.icmpCount >= icmpFloodThreshold) {
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.ICMP_FLOOD,
                    ThreatLevel.HIGH,
                    srcIP,
                    String.format("%d ICMP Echo Requests in %ds window", stats.icmpCount, timeWindowSeconds),
                    stats.icmpCount, timeWindowSeconds,
                    icmp.getDestinationIP(), -1, -1,
                    icmp
                );
                fireAlert(alert);
                stats.reset(at);
            }
        }

        private void checkHttpFlood(HTTPPacket http, IpStats stats, String srcIP, LocalDateTime at) {
            if (!http.isRequest()) return;
            stats.httpCount++;

            if (stats.httpCount >= httpFloodThreshold) {
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.HTTP_FLOOD,
                    ThreatLevel.HIGH,
                    srcIP,
                    String.format("%d HTTP requests in %ds window", stats.httpCount, timeWindowSeconds),
                    stats.httpCount, timeWindowSeconds,
                    http.getDestinationIP(), http.getSourcePort(), http.getDestinationPort(),
                    http
                );
                fireAlert(alert);
                stats.reset(at);
            }
        }

        private void checkPortScan(TCPPacket tcp, IpStats stats, String srcIP, LocalDateTime at) {
                if (!tcp.isSyn()) return;
                checkPortScan(tcp.getDestinationPort(), tcp.getSourcePort(), stats, srcIP, at, tcp);
            }

        private void checkPortScan(UDPPacket udp, IpStats stats, String srcIP, LocalDateTime at) {
            checkPortScan(udp.getDestinationPort(), udp.getSourcePort(), stats, srcIP, at, udp);
        }

        private void checkPortScan(int destPort, int sourcePort, IpStats stats,
                                  String srcIP, LocalDateTime at, Packet sample) {
            stats.uniquePorts.add(destPort);

            if (stats.uniquePorts.size() >= portScanThreshold) {
                List<Integer> ports = new ArrayList<>(stats.uniquePorts);
                Collections.sort(ports);
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.PORT_SCAN,
                    ThreatLevel.MEDIUM,
                    srcIP,
                    String.format("%d unique ports probed in %ds window: %s",
                        stats.uniquePorts.size(), timeWindowSeconds, ports),
                    stats.uniquePorts.size(), timeWindowSeconds,
                    sample.getDestinationIP(), sourcePort, destPort,
                    sample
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
            // Replay has no interface/routing context. Loopback, link-local and
            // private addresses are ordinary in captures, so do not call them spoofed.
            // Only 0.0.0.0 is a suspicious reserved source in this educational detector.
            if (src.equals("0.0.0.0")) {
                ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.AttackType.IP_SPOOFING,
                    ThreatLevel.MEDIUM,
                    src,
                    "Source IP is unspecified (0.0.0.0) — possible spoofed packet",
                    packet
                );
                fireAlert(alert);
            }
        }

    // ── Block / allow management ──────────────────────────────────────────────

        /**
         * Blocks an IP only when explicitly requested by the UI. Alerts for that
         * IP are marked blocked; packets from it are dropped by analyse().
         */
        public boolean blockIP(String ip) {
            if (allowedIPs.contains(ip)) return false;
            boolean added = blockedIPs.add(ip);
            if (added) {
                synchronized (alertHistory) {
                    for (ThreatAlert alert : alertHistory) {
                        if (ip.equals(alert.getSourceIP())) alert.markBlocked();
                    }
                }
            }
            return added;
        }

        public void unblockIP(String ip) {
                blockedIPs.remove(ip);
                ipStatsMap.remove(ip);
                synchronized (alertHistory) {
                    for (ThreatAlert alert : alertHistory) {
                        if (ip.equals(alert.getSourceIP())) alert.clearBlocked();
                    }
                }
            }

            public void allowIP(String ip) {
                allowedIPs.add(ip);
                blockedIPs.remove(ip);
                ipStatsMap.remove(ip);
                synchronized (alertHistory) {
                    for (ThreatAlert alert : alertHistory) {
                        if (ip.equals(alert.getSourceIP())) alert.clearBlocked();
                    }
                }
            }

        public void unallowIP(String ip) {
            allowedIPs.remove(ip);
        }

        public void clearAllowList() {
            allowedIPs.clear();
        }

        public boolean isAllowed(String ip) {
            return allowedIPs.contains(ip);
        }

        public void unblockAll() {
                blockedIPs.clear();
                ipStatsMap.clear();
            }

            public void clearAlerts() {
                synchronized (alertHistory) {
                    alertHistory.clear();
                }
            }

        // ── Getters ────────────────────────────────────────────────────────────

        public Set<String> getBlockedIPs()          { return Collections.unmodifiableSet(blockedIPs); }
        public Set<String> getAllowedIPs()           { return Collections.unmodifiableSet(allowedIPs); }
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
