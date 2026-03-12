package com.packetsniffer.security;

import com.packetsniffer.model.Packet;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Immutable record of a detected network threat.
 *
 * OOP concepts demonstrated:
 * - Encapsulation: all fields final, no setters
 * - Composition: holds a reference to the triggering Packet
 */
public class ThreatAlert {

    public enum AttackType {
        SYN_FLOOD       ("SYN Flood",        "High volume of TCP SYN packets from one source — possible DoS attack"),
        UDP_FLOOD       ("UDP Flood",         "High volume of UDP packets from one source — possible DoS attack"),
        ICMP_FLOOD      ("ICMP Flood",        "High volume of ICMP Echo Requests (Ping flood) from one source"),
        HTTP_FLOOD      ("HTTP Flood",        "High volume of HTTP requests from one source — possible Layer 7 DoS"),
        PORT_SCAN       ("Port Scan",         "Multiple different destination ports targeted from one IP in short time"),
        IP_SPOOFING     ("Possible IP Spoof", "Packets with invalid or reserved source IP ranges detected"),
        LARGE_PACKET    ("Oversized Packet",  "Packet exceeds normal MTU — possible fragmentation attack");

        private final String name;
        private final String description;

        AttackType(String name, String description) {
            this.name = name;
            this.description = description;
        }

        public String getName()        { return name; }
        public String getDescription() { return description; }
    }

    private static final DateTimeFormatter FMT =
        DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private final AttackType attackType;
    private final ThreatLevel level;
    private final String sourceIP;
    private final String details;
    private final LocalDateTime detectedAt;
    private final Packet triggeringPacket;
    private boolean blocked;

    public ThreatAlert(AttackType attackType, ThreatLevel level,
                       String sourceIP, String details, Packet triggeringPacket) {
        this.attackType       = attackType;
        this.level            = level;
        this.sourceIP         = sourceIP;
        this.details          = details;
        this.triggeringPacket = triggeringPacket;
        this.detectedAt       = LocalDateTime.now();
        this.blocked          = false;
    }

    public void markBlocked()           { this.blocked = true; }

    public AttackType getAttackType()   { return attackType; }
    public ThreatLevel getLevel()       { return level; }
    public String getSourceIP()         { return sourceIP; }
    public String getDetails()          { return details; }
    public LocalDateTime getDetectedAt(){ return detectedAt; }
    public String getFormattedTime()    { return detectedAt.format(FMT); }
    public Packet getTriggeringPacket() { return triggeringPacket; }
    public boolean isBlocked()          { return blocked; }

    public String getSummary() {
        return String.format("[%s] %s from %s — %s%s",
            getFormattedTime(),
            attackType.getName(),
            sourceIP,
            details,
            blocked ? " [BLOCKED]" : "");
    }
}
