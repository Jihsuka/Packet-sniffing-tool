package com.packetsniffer.capture;

import com.packetsniffer.model.Packet;
import com.packetsniffer.filter.Filterable;
import com.packetsniffer.security.ThreatDetector;
import com.packetsniffer.security.ThreatAlert;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;

/**
 * Core capture engine that manages packet generation and delivery to listeners.
 *
 * OOP concepts demonstrated:
 * - Encapsulation: capture state hidden behind start/stop/pause methods
 * - Observer pattern: listeners (Consumer<Packet>) are notified of new packets
 * - Composition: holds a ThreatDetector that analyses every packet
 * - Concurrency: ScheduledExecutorService runs capture on a background thread
 */
public class CaptureEngine {

    public enum CaptureState { IDLE, RUNNING, PAUSED }

    private CaptureState state = CaptureState.IDLE;
    private ScheduledExecutorService scheduler;

    // Observer list — GUI registers itself here to receive packets
    private final List<Consumer<Packet>> listeners = new ArrayList<>();

    // All captured packets (unfiltered, including blocked ones)
    private final List<Packet> capturedPackets = new ArrayList<>();

    // Active filter — null means show all
    private Filterable activeFilter = null;

    // Security engine — analyses every packet for threats
    private final ThreatDetector threatDetector = new ThreatDetector();

    // Packets per second (adjustable via GUI)
    private int captureRate = 3;

    // Statistics
    private int totalCaptured = 0;
    private int totalBlocked  = 0;
    private int tcpCount  = 0;
    private int udpCount  = 0;
    private int icmpCount = 0;
    private int httpCount = 0;

    // ── Listener management ────────────────────────────────────────────────

    public void addPacketListener(Consumer<Packet> listener) {
        listeners.add(listener);
    }

    public void removePacketListener(Consumer<Packet> listener) {
        listeners.remove(listener);
    }

    private void notifyListeners(Packet packet) {
        listeners.forEach(l -> l.accept(packet));
    }

    // ── Capture control ────────────────────────────────────────────────────

    public void start() {
        if (state == CaptureState.RUNNING) return;
        state = CaptureState.RUNNING;
        scheduler = Executors.newSingleThreadScheduledExecutor();
        long intervalMs = 1000L / captureRate;
        scheduler.scheduleAtFixedRate(this::capturePacket, 0, intervalMs, TimeUnit.MILLISECONDS);
    }

    public void pause() {
        if (state == CaptureState.RUNNING) {
            state = CaptureState.PAUSED;
            scheduler.shutdown();
        }
    }

    public void resume() {
        if (state == CaptureState.PAUSED) start();
    }

    public void stop() {
        if (scheduler != null) scheduler.shutdown();
        state = CaptureState.IDLE;
    }

    public void clear() {
        stop();
        capturedPackets.clear();
        totalCaptured = 0;
        totalBlocked  = 0;
        tcpCount = udpCount = icmpCount = httpCount = 0;
        threatDetector.unblockAll();
        PacketGenerator.resetCounter();
    }

    // ── Core capture method ────────────────────────────────────────────────

    private void capturePacket() {
        Packet packet = PacketGenerator.createRandomPacket();

        // Run security analysis — returns false if the packet should be dropped
        boolean safe = threatDetector.analyse(packet);

        synchronized (capturedPackets) {
            capturedPackets.add(packet);
            totalCaptured++;
            if (!safe) totalBlocked++;
            else updateStats(packet);
        }

        // Only pass safe packets to the GUI listener (blocked packets are silently dropped)
        if (safe && (activeFilter == null || activeFilter.matches(packet))) {
            notifyListeners(packet);
        }
    }

    private void updateStats(Packet packet) {
        switch (packet.getProtocol()) {
            case "TCP"  -> tcpCount++;
            case "UDP"  -> udpCount++;
            case "ICMP" -> icmpCount++;
            case "HTTP" -> httpCount++;
        }
    }

    // ── Filter management ──────────────────────────────────────────────────

    public void setFilter(Filterable filter) { this.activeFilter = filter; }
    public void clearFilter()               { this.activeFilter = null; }

    public List<Packet> getFilteredPackets() {
        synchronized (capturedPackets) {
            if (activeFilter == null) return Collections.unmodifiableList(capturedPackets);
            return capturedPackets.stream().filter(activeFilter::matches).toList();
        }
    }

    // ── Security access ────────────────────────────────────────────────────

    public ThreatDetector getThreatDetector() { return threatDetector; }

    // ── Getters ────────────────────────────────────────────────────────────

    public CaptureState getState()    { return state; }
    public int getTotalCaptured()     { return totalCaptured; }
    public int getTotalBlocked()      { return totalBlocked; }
    public int getTcpCount()          { return tcpCount; }
    public int getUdpCount()          { return udpCount; }
    public int getIcmpCount()         { return icmpCount; }
    public int getHttpCount()         { return httpCount; }
    public int getCaptureRate()       { return captureRate; }

    public void setCaptureRate(int rate) {
        if (rate < 1 || rate > 20)
            throw new IllegalArgumentException("Capture rate must be between 1 and 20 packets/sec");
        this.captureRate = rate;
        if (state == CaptureState.RUNNING) { stop(); start(); }
    }
}
