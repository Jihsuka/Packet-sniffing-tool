package com.packetsniffer.exception;

/**
 * Custom exceptions for the Packet Sniffer application.
 *
 * OOP concepts demonstrated:
 * - Exception handling: custom checked and unchecked exceptions
 * - Inheritance: all extend standard Java exception classes
 */

// ─── Base exception for all sniffer errors ──────────────────────────────────
class PacketSnifferException extends Exception {
    public PacketSnifferException(String message) {
        super(message);
    }
    public PacketSnifferException(String message, Throwable cause) {
        super(message, cause);
    }
}

// ─── Thrown when packet capture fails ───────────────────────────────────────
public class CaptureException extends PacketSnifferException {
    public CaptureException(String message) {
        super(message);
    }
    public CaptureException(String message, Throwable cause) {
        super(message, cause);
    }
}

// ─── Thrown when an invalid filter is applied ───────────────────────────────
class InvalidFilterException extends PacketSnifferException {
    public InvalidFilterException(String message) {
        super(message);
    }
}

// ─── Thrown when packet parsing fails ───────────────────────────────────────
class PacketParseException extends RuntimeException {
    public PacketParseException(String message) {
        super(message);
    }
    public PacketParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
