package com.packetsniffer.gui;

import com.packetsniffer.model.Packet;
import com.packetsniffer.model.TCPPacket;
import com.packetsniffer.model.UDPPacket;
import com.packetsniffer.security.ThreatAlert;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.format.DateTimeFormatter;
import java.util.List;

/** Small CSV/JSON exporters so capture evidence can leave the application. */
public final class ExportUtil {

    private static final DateTimeFormatter TIME =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS");

    private ExportUtil() {}

    public static void exportPacketsCsv(List<Packet> packets, File file) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("timestamp,id,protocol,source_ip,source_port,destination_ip,destination_port,size,summary,blocked\n");
        for (Packet p : packets) {
            int sp = -1, dp = -1;
            if (p instanceof TCPPacket tcp) { sp = tcp.getSourcePort(); dp = tcp.getDestinationPort(); }
            else if (p instanceof UDPPacket udp) { sp = udp.getSourcePort(); dp = udp.getDestinationPort(); }
            sb.append(csv(p.getFormattedTime())).append(',')
              .append(p.getId()).append(',')
              .append(csv(p.getProtocol())).append(',')
              .append(csv(p.getSourceIP())).append(',').append(sp).append(',')
              .append(csv(p.getDestinationIP())).append(',').append(dp).append(',')
              .append(p.getPacketSize()).append(',')
              .append(csv(p.getSummary())).append(",false\n");
        }
        Files.writeString(file.toPath(), sb.toString(), StandardCharsets.UTF_8);
    }

    public static void exportAlertsCsv(List<ThreatAlert> alerts, File file) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("timestamp,level,attack_type,source_ip,destination_ip,source_port,destination_port,count,window_seconds,blocked,evidence,details\n");
        for (ThreatAlert a : alerts) {
            sb.append(csv(a.getFormattedTime())).append(',')
              .append(csv(a.getLevel().getLabel())).append(',')
              .append(csv(a.getAttackType().getName())).append(',')
              .append(csv(a.getSourceIP())).append(',')
              .append(csv(a.getDestinationIP() == null ? "" : a.getDestinationIP())).append(',')
              .append(a.getSourcePort()).append(',').append(a.getDestinationPort()).append(',')
              .append(a.getPacketCount()).append(',').append(a.getWindowSeconds()).append(',')
              .append(a.isBlocked() ? "true" : "false").append(',')
              .append(csv(a.getEvidence())).append(',')
              .append(csv(a.getDetails())).append('\n');
        }
        Files.writeString(file.toPath(), sb.toString(), StandardCharsets.UTF_8);
    }

    public static void exportPacketsJson(List<Packet> packets, File file) throws IOException {
        StringBuilder sb = new StringBuilder("{\n  \"packets\": [\n");
        for (int i = 0; i < packets.size(); i++) {
            Packet p = packets.get(i);
            int sp = -1, dp = -1;
            if (p instanceof TCPPacket tcp) { sp = tcp.getSourcePort(); dp = tcp.getDestinationPort(); }
            else if (p instanceof UDPPacket udp) { sp = udp.getSourcePort(); dp = udp.getDestinationPort(); }
            sb.append("    {\"id\":").append(p.getId())
              .append(",\"timestamp\":\"").append(escape(p.getFormattedTime())).append('"')
              .append(",\"protocol\":\"").append(escape(p.getProtocol())).append('"')
              .append(",\"source_ip\":\"").append(escape(p.getSourceIP())).append('"')
              .append(",\"source_port\":").append(sp)
              .append(",\"destination_ip\":\"").append(escape(p.getDestinationIP())).append('"')
              .append(",\"destination_port\":").append(dp)
              .append(",\"size\":").append(p.getPacketSize())
              .append(",\"summary\":\"").append(escape(p.getSummary())).append("\"}")
              .append(i < packets.size() - 1 ? "," : "").append('\n');
        }
        sb.append("  ]\n}\n");
        Files.writeString(file.toPath(), sb.toString(), StandardCharsets.UTF_8);
    }

    public static void exportAlertsJson(List<ThreatAlert> alerts, File file) throws IOException {
        StringBuilder sb = new StringBuilder("{\n  \"alerts\": [\n");
        for (int i = 0; i < alerts.size(); i++) {
            ThreatAlert a = alerts.get(i);
            sb.append("    {\"timestamp\":\"").append(escape(a.getFormattedTime()))
              .append("\",\"level\":\"").append(escape(a.getLevel().getLabel()))
              .append("\",\"attack_type\":\"").append(escape(a.getAttackType().getName()))
              .append("\",\"source_ip\":\"").append(escape(a.getSourceIP()))
              .append("\",\"destination_ip\":\"").append(escape(a.getDestinationIP() == null ? "" : a.getDestinationIP()))
              .append("\",\"source_port\":").append(a.getSourcePort())
              .append(",\"destination_port\":").append(a.getDestinationPort())
              .append(",\"count\":").append(a.getPacketCount())
              .append(",\"window_seconds\":").append(a.getWindowSeconds())
              .append(",\"blocked\":").append(a.isBlocked())
              .append(",\"evidence\":\"").append(escape(a.getEvidence()))
              .append("\",\"details\":\"").append(escape(a.getDetails())).append("\"}")
              .append(i < alerts.size() - 1 ? "," : "").append('\n');
        }
        sb.append("  ]\n}\n");
        Files.writeString(file.toPath(), sb.toString(), StandardCharsets.UTF_8);
    }

    private static String csv(String value) {
        String s = value == null ? "" : value;
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static String escape(String value) {
        String s = value == null ? "" : value;
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }
}