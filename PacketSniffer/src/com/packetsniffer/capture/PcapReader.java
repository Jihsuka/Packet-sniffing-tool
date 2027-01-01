package com.packetsniffer.capture;

import com.packetsniffer.model.HTTPPacket;
import com.packetsniffer.model.ICMPPacket;
import com.packetsniffer.model.Packet;
import com.packetsniffer.model.TCPPacket;
import com.packetsniffer.model.UDPPacket;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Reads classic pcap and pcapng files and converts IPv4/ETHEREAL packets into
 * the application's model. TCP/UDP/ICMP/HTTP are supported; unsupported or
 * fragmented packets are skipped so one bad record does not abort a capture.
 */
public final class PcapReader {

    private PcapReader() {}

    public static List<Packet> read(Path path) throws IOException {
        byte[] data = Files.readAllBytes(path);
        if (data.length < 4) throw new IOException("File is too small to be a pcap/pcapng file");
        if (isPcapNg(data)) return readPcapNg(data);
        return readPcap(data);
    }

    private static boolean isPcapNg(byte[] data) {
        return data.length >= 12
            && (data[0] & 0xff) == 0x0a && (data[1] & 0xff) == 0x0d
            && (data[2] & 0xff) == 0x0d && (data[3] & 0xff) == 0x0a;
    }

    // ── Classic pcap ────────────────────────────────────────────────────────

    private static List<Packet> readPcap(byte[] data) throws IOException {
        if (data.length < 24) throw new IOException("Truncated pcap global header");
        int magic = ((data[0] & 0xff) << 24) | ((data[1] & 0xff) << 16)
                 | ((data[2] & 0xff) << 8)  | (data[3] & 0xff);
        boolean little;
        boolean nanosecond;
        switch (magic) {
            case 0xa1b2c3d4 -> { little = false; nanosecond = false; }
            case 0xd4c3b2a1 -> { little = true;  nanosecond = false; }
            case 0xa1b23c4d -> { little = false; nanosecond = true; }
            case 0x4d3cb2a1 -> { little = true;  nanosecond = true; }
            default -> throw new IOException("Not a pcap file (bad magic)");
        }

        int network = readInt(data, 20, little);
        List<Packet> packets = new ArrayList<>();
        int offset = 24;
        int id = 1;
        while (offset + 16 <= data.length) {
            long sec = readUInt(data, offset, little);
            long frac = readUInt(data, offset + 4, little);
            int incl = (int) readUInt(data, offset + 8, little);
            int original = (int) readUInt(data, offset + 12, little);
            offset += 16;
            if (incl < 0 || offset + incl > data.length) throw new IOException("Truncated pcap packet record");
            long nanos = nanosecond ? frac : frac * 1000L;
            LocalDateTime timestamp = LocalDateTime.ofInstant(
                Instant.ofEpochSecond(sec, nanos), ZoneId.systemDefault());
            Packet packet = decodeFrame(Arrays.copyOfRange(data, offset, offset + incl),
                network, id++, timestamp);
            offset += incl;
            if (packet != null) packets.add(packet);
        }
        return packets;
    }

    // ── pcapng ─────────────────────────────────────────────────────────────

    private static List<Packet> readPcapNg(byte[] data) throws IOException {
        List<Packet> packets = new ArrayList<>();
        List<Integer> linkTypes = new ArrayList<>();
        boolean little = true;
        int offset = 0;
        int id = 1;

        while (offset + 12 <= data.length) {
            int type = readInt(data, offset, little);
            int totalLength = readInt(data, offset + 4, little);
            if (totalLength < 12 || offset + totalLength > data.length)
                throw new IOException("Truncated pcapng block");

            if (type == 0x0A0D0D0A) {
                // Section Header Block: byte-order magic is at body offset 0.
                little = data[offset + 8] == 0x4d;
                linkTypes.clear();
            } else if (type == 1) {
                // Interface Description Block
                if (offset + 20 <= data.length)
                    linkTypes.add(readInt(data, offset + 8, little));
            } else if (type == 6) {
                // Enhanced Packet Block
                if (offset + 28 <= data.length) {
                    int interfaceId = readInt(data, offset + 8, little);
                    long high = readUInt(data, offset + 12, little);
                    long low = readUInt(data, offset + 16, little);
                    int captured = (int) readUInt(data, offset + 20, little);
                    int original = (int) readUInt(data, offset + 24, little);
                    int dataOffset = offset + 28;
                    if (captured >= 0 && dataOffset + captured <= data.length) {
                        int linkType = interfaceId >= 0 && interfaceId < linkTypes.size()
                            ? linkTypes.get(interfaceId) : 1;
                        long timestamp = (high << 32) | low;
                        LocalDateTime time = LocalDateTime.ofInstant(
                            Instant.ofEpochSecond(timestamp / 1_000_000L,
                                (int) (timestamp % 1_000_000L) * 1000L),
                            ZoneId.systemDefault());
                        Packet packet = decodeFrame(
                            Arrays.copyOfRange(data, dataOffset, dataOffset + captured),
                            linkType, id++, time);
                        if (packet != null) packets.add(packet);
                    }
                }
            }
            offset += totalLength;
        }
        return packets;
    }

    // ── Frame / IP decoding ─────────────────────────────────────────────────

    private static Packet decodeFrame(byte[] frame, int linkType, int id, LocalDateTime timestamp) {
        int offset = 0;
        int etherType;

        if (linkType == 1) { // Ethernet
            if (frame.length < 14) return null;
            etherType = ((frame[12] & 0xff) << 8) | (frame[13] & 0xff);
            offset = 14;
            if (etherType == 0x8100 && frame.length >= 18) { // VLAN
                etherType = ((frame[16] & 0xff) << 8) | (frame[17] & 0xff);
                offset = 18;
            }
        } else if (linkType == 101) { // Raw IP
            etherType = 0x0800;
        } else if (linkType == 113) { // Linux cooked capture
            if (frame.length < 16) return null;
            etherType = ((frame[14] & 0xff) << 8) | (frame[15] & 0xff);
            offset = 16;
        } else {
            return null;
        }

        if (etherType == 0x0800) return parseIpv4(frame, offset, id, timestamp);
        return null; // IPv6 is not represented by the current model
    }

    private static Packet parseIpv4(byte[] frame, int offset, int id, LocalDateTime timestamp) {
        if (offset + 20 > frame.length) return null;
        int version = frame[offset] >> 4;
        if (version != 4) return null;
        int ihl = (frame[offset] & 0x0f) * 4;
        if (ihl < 20 || offset + ihl > frame.length) return null;
        int totalLength = ((frame[offset + 2] & 0xff) << 8) | (frame[offset + 3] & 0xff);
        if (totalLength < ihl) totalLength = frame.length - offset;
        if (offset + totalLength > frame.length) totalLength = frame.length - offset;

        int fragmentOffset = ((frame[offset + 6] & 0x1f) << 8) | (frame[offset + 7] & 0xff);
        if (fragmentOffset != 0) return null; // reassembly is out of scope

        int protocol = frame[offset + 9] & 0xff;
        String source = ipToString(frame, offset + 12, 4);
        String destination = ipToString(frame, offset + 16, 4);
        int payloadOffset = offset + ihl;
        int payloadLength = totalLength - ihl;

        return switch (protocol) {
            case 6  -> parseTcp(frame, payloadOffset, payloadLength, id, timestamp, source, destination);
            case 17 -> parseUdp(frame, payloadOffset, payloadLength, id, timestamp, source, destination);
            case 1  -> parseIcmp(frame, payloadOffset, payloadLength, id, timestamp, source, destination);
            default -> null;
        };
    }

    private static Packet parseTcp(byte[] frame, int offset, int length, int id,
                                   LocalDateTime timestamp, String source, String destination) {
        if (length < 20) return null;
        int sourcePort = ((frame[offset] & 0xff) << 8) | (frame[offset + 1] & 0xff);
        int destinationPort = ((frame[offset + 2] & 0xff) << 8) | (frame[offset + 3] & 0xff);
        int sequence = (int) (((frame[offset + 4] & 0xffL) << 24) | ((frame[offset + 5] & 0xffL) << 16)
                     | ((frame[offset + 6] & 0xffL) << 8)  | (frame[offset + 7] & 0xffL));
        int dataOffset = (frame[offset + 12] >> 4) * 4;
        if (dataOffset < 20 || offset + dataOffset > frame.length) return null;
        int flags = frame[offset + 13] & 0xff;
        int window = ((frame[offset + 14] & 0xff) << 8) | (frame[offset + 15] & 0xff);
        int payloadLength = length - dataOffset;
        byte[] payload = Arrays.copyOfRange(frame, offset + dataOffset, offset + length);
        byte[] raw = Arrays.copyOfRange(frame, offset - (length - payloadLength), offset + length);

        if (isHttp(payload)) {
            HttpData http = parseHttp(payload);
            return new HTTPPacket(id, source, destination, length, raw,
                sourcePort, destinationPort,
                (flags & 0x02) != 0, (flags & 0x10) != 0, (flags & 0x01) != 0,
                (flags & 0x04) != 0, sequence, window,
                http.method(), http.host(), http.path(), http.statusCode(), http.isRequest(),
                timestamp);
        }
        return new TCPPacket(id, source, destination, length, raw,
            sourcePort, destinationPort,
            (flags & 0x02) != 0, (flags & 0x10) != 0, (flags & 0x01) != 0,
            (flags & 0x04) != 0, sequence, window, timestamp);
    }

    private static Packet parseUdp(byte[] frame, int offset, int length, int id,
                                  LocalDateTime timestamp, String source, String destination) {
        if (length < 8) return null;
        int sourcePort = ((frame[offset] & 0xff) << 8) | (frame[offset + 1] & 0xff);
        int destinationPort = ((frame[offset + 2] & 0xff) << 8) | (frame[offset + 3] & 0xff);
        int udpLength = ((frame[offset + 4] & 0xff) << 8) | (frame[offset + 5] & 0xff);
        if (udpLength < 8) udpLength = length;
        if (udpLength > length) udpLength = length;
        int dataLength = udpLength - 8;
        byte[] raw = Arrays.copyOfRange(frame, offset - (length - udpLength), offset + length);
        return new UDPPacket(id, source, destination, length, raw,
            sourcePort, destinationPort, dataLength, timestamp);
    }

    private static Packet parseIcmp(byte[] frame, int offset, int length, int id,
                                   LocalDateTime timestamp, String source, String destination) {
        if (length < 8) return null;
        int type = frame[offset] & 0xff;
        int code = frame[offset + 1] & 0xff;
        int checksum = ((frame[offset + 2] & 0xff) << 8) | (frame[offset + 3] & 0xff);
        ICMPPacket.ICMPType icmpType = switch (type) {
            case 0 -> ICMPPacket.ICMPType.ECHO_REPLY;
            case 8 -> ICMPPacket.ICMPType.ECHO_REQUEST;
            case 3 -> ICMPPacket.ICMPType.DESTINATION_UNREACHABLE;
            case 11 -> ICMPPacket.ICMPType.TIME_EXCEEDED;
            default -> ICMPPacket.ICMPType.UNKNOWN;
        };
        return new ICMPPacket(id, source, destination, length, Arrays.copyOfRange(frame, offset, offset + length),
            icmpType, code, checksum, timestamp);
    }

    // ── HTTP helpers ────────────────────────────────────────────────────────

    private static boolean isHttp(byte[] payload) {
        if (payload.length < 5) return false;
        return payload[0] == 'H' && payload[1] == 'T' && payload[2] == 'T'
            && payload[3] == 'P' && (payload[4] == '/'
            || payload[4] == ' ');
    }

    private static HttpData parseHttp(byte[] payload) {
        String text = new String(payload, java.nio.charset.StandardCharsets.ISO_8859_1);
        String firstLine = text.split("\r?\n", 2)[0];
        if (firstLine.startsWith("HTTP/")) {
            String[] parts = firstLine.split(" ");
            int status = parts.length > 1 ? parseInt(parts[1], 0) : 0;
            return new HttpData(HTTPPacket.HttpMethod.UNKNOWN, "", "/", status, false);
        }
        String[] parts = firstLine.split(" ");
        if (parts.length < 2) return new HttpData(HTTPPacket.HttpMethod.UNKNOWN, "", "/", 0, true);
        HTTPPacket.HttpMethod method = switch (parts[0].toUpperCase()) {
            case "GET" -> HTTPPacket.HttpMethod.GET;
            case "POST" -> HTTPPacket.HttpMethod.POST;
            case "PUT" -> HTTPPacket.HttpMethod.PUT;
            case "DELETE" -> HTTPPacket.HttpMethod.DELETE;
            case "HEAD" -> HTTPPacket.HttpMethod.HEAD;
            case "OPTIONS" -> HTTPPacket.HttpMethod.OPTIONS;
            default -> HTTPPacket.HttpMethod.UNKNOWN;
        };
        String host = "";
        String path = parts[1];
        for (String line : text.split("\r?\n")) {
            if (line.length() > 5 && line.regionMatches(true, 0, "Host:", 0, 5)) {
                host = line.substring(5).trim();
                break;
            }
        }
        if (!path.startsWith("/")) path = "/" + path;
        return new HttpData(method, host, path, 0, true);
    }

    private record HttpData(HTTPPacket.HttpMethod method, String host, String path,
                           int statusCode, boolean isRequest) {}

    // ── Byte helpers ────────────────────────────────────────────────────────

    private static int readInt(byte[] data, int offset, boolean little) {
        return little
            ? (data[offset] & 0xff) | ((data[offset + 1] & 0xff) << 8)
              | ((data[offset + 2] & 0xff) << 16) | ((data[offset + 3] & 0xff) << 24)
            : ((data[offset] & 0xff) << 24) | ((data[offset + 1] & 0xff) << 16)
              | ((data[offset + 2] & 0xff) << 8) | (data[offset + 3] & 0xff);
    }

    private static long readUInt(byte[] data, int offset, boolean little) {
        return little
            ? (data[offset] & 0xffL) | ((data[offset + 1] & 0xffL) << 8)
              | ((data[offset + 2] & 0xffL) << 16) | ((data[offset + 3] & 0xffL) << 24)
            : ((data[offset] & 0xffL) << 24) | ((data[offset + 1] & 0xffL) << 16)
              | ((data[offset + 2] & 0xffL) << 8) | (data[offset + 3] & 0xffL);
    }

    private static String ipToString(byte[] data, int offset, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            if (i > 0) sb.append('.');
            sb.append(data[offset + i] & 0xff);
        }
        return sb.toString();
    }

    private static int parseInt(String value, int fallback) {
        try { return Integer.parseInt(value); }
        catch (NumberFormatException e) { return fallback; }
    }
}