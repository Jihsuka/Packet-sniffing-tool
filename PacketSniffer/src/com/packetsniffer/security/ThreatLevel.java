package com.packetsniffer.security;

/**
 * Severity levels for detected network threats.
 */
public enum ThreatLevel {
    LOW("Low", new java.awt.Color(255, 230, 150)),
    MEDIUM("Medium", new java.awt.Color(255, 165, 50)),
    HIGH("High", new java.awt.Color(220, 60, 60)),
    CRITICAL("Critical", new java.awt.Color(140, 0, 0));

    private final String label;
    private final java.awt.Color color;

    ThreatLevel(String label, java.awt.Color color) {
        this.label = label;
        this.color = color;
    }

    public String getLabel()        { return label; }
    public java.awt.Color getColor(){ return color; }
}
