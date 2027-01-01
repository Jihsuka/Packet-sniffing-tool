package com.packetsniffer.model;

import java.time.LocalDateTime;

/**
 * A connection/socket observation with an owning process. Timestamps are local
 * date-time values on the same clock as the capture; production telemetry should
 * record a documented time basis and clock offset.
 */
public record ProcessAttributionEvent(
    LocalDateTime start,
    LocalDateTime end,
    int pid,
    String process,
    String image,
    String localIp,
    int localPort,
    String remoteIp,
    int remotePort,
    String protocol,
    Boolean vpn
) {
    public ProcessAttributionEvent {
        if (start == null || end == null) throw new IllegalArgumentException("start/end are required");
        if (!end.isAfter(start)) throw new IllegalArgumentException("end must be after start");
        if (process == null || process.isBlank()) throw new IllegalArgumentException("process is required");
        if (localIp == null || remoteIp == null) throw new IllegalArgumentException("IPs are required");
        if (localPort < 0 || remotePort < 0) throw new IllegalArgumentException("ports must be non-negative");
        protocol = protocol == null || protocol.isBlank() ? "TCP" : protocol.toUpperCase();
        vpn = vpn == null ? null : vpn;
    }
}