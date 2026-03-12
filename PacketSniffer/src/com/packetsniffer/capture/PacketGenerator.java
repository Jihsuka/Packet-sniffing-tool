package com.packetsniffer.capture;

import com.packetsniffer.model.*;
import java.util.Random;

/**
 * Simulates realistic network packet capture.
 * In a real implementation this would hook into a network interface (e.g. via pcap4j).
 * For portfolio purposes, this generates realistic-looking packets so the GUI is fully functional.
 *
 * OOP concepts demonstrated:
 * - Factory method pattern: createRandomPacket() returns different Packet subtypes
 * - Polymorphism: returns Packet reference pointing to TCP/UDP/ICMP/HTTP instances
 */
public class PacketGenerator {

    private static final Random random = new Random();
    private static int packetCounter = 1;

    // Common IPs and ports for realistic simulation
    private static final String[] SAMPLE_IPS = {
        "192.168.1.1", "192.168.1.100", "192.168.1.105",
        "10.0.0.1",    "10.0.0.25",     "172.16.0.5",
        "8.8.8.8",     "8.8.4.4",       "1.1.1.1",
        "142.250.80.46", "104.244.42.1", "151.101.1.140"
    };

    private static final String[] HOSTNAMES = {
        "google.com", "facebook.com", "twitter.com",
        "cloudflare.com", "amazon.com", "github.com"
    };

    private static final String[] HTTP_PATHS = {
        "/", "/api/v1/users", "/search?q=java",
        "/index.html", "/login", "/favicon.ico"
    };

    private static final int[] COMMON_PORTS = {
        80, 443, 8080, 22, 53, 3306, 5432, 25, 110, 143
    };

    /**
     * Creates a random realistic-looking packet.
     * Returns a Packet reference (polymorphism) — caller doesn't know the subtype.
     */
    public static Packet createRandomPacket() {
        int type = random.nextInt(10); // Weighted distribution

        if (type < 3)      return createTCPPacket();
        else if (type < 5) return createHTTPPacket();
        else if (type < 7) return createUDPPacket();
        else               return createICMPPacket();
    }

    private static String randomIP() {
        return SAMPLE_IPS[random.nextInt(SAMPLE_IPS.length)];
    }

    private static int randomPort() {
        // Mix of common ports and ephemeral ports
        return random.nextBoolean()
            ? COMMON_PORTS[random.nextInt(COMMON_PORTS.length)]
            : random.nextInt(16383) + 49152; // ephemeral range
    }

    public static TCPPacket createTCPPacket() {
        int id = packetCounter++;
        boolean syn = random.nextBoolean();
        boolean ack = !syn || random.nextBoolean();
        boolean fin = !syn && random.nextInt(10) == 0;
        boolean rst = !syn && !fin && random.nextInt(20) == 0;

        return new TCPPacket(
            id,
            randomIP(), randomIP(),
            random.nextInt(1400) + 54,
            generateRawData(random.nextInt(1400) + 54),
            randomPort(), randomPort(),
            syn, ack, fin, rst,
            random.nextInt(Integer.MAX_VALUE),
            random.nextInt(65535) + 1
        );
    }

    public static UDPPacket createUDPPacket() {
        int id = packetCounter++;
        int dataLen = random.nextInt(512) + 8;
        return new UDPPacket(
            id,
            randomIP(), randomIP(),
            dataLen + 28,
            generateRawData(dataLen + 28),
            randomPort(), randomPort(),
            dataLen
        );
    }

    public static ICMPPacket createICMPPacket() {
        int id = packetCounter++;
        ICMPPacket.ICMPType[] types = ICMPPacket.ICMPType.values();
        ICMPPacket.ICMPType type = types[random.nextInt(types.length - 1)]; // skip UNKNOWN
        return new ICMPPacket(
            id,
            randomIP(), randomIP(),
            random.nextInt(56) + 28,
            generateRawData(64),
            type,
            random.nextInt(16),
            random.nextInt(65535)
        );
    }

    public static HTTPPacket createHTTPPacket() {
        int id = packetCounter++;
        boolean isRequest = random.nextBoolean();
        HTTPPacket.HttpMethod[] methods = HTTPPacket.HttpMethod.values();
        HTTPPacket.HttpMethod method = methods[random.nextInt(4)]; // GET/POST/PUT/DELETE
        String host = HOSTNAMES[random.nextInt(HOSTNAMES.length)];
        String path = HTTP_PATHS[random.nextInt(HTTP_PATHS.length)];
        int[] statusCodes = {200, 200, 200, 301, 302, 400, 403, 404, 500};
        int status = isRequest ? 0 : statusCodes[random.nextInt(statusCodes.length)];

        return new HTTPPacket(
            id,
            randomIP(), randomIP(),
            random.nextInt(1200) + 200,
            generateRawData(random.nextInt(1200) + 200),
            randomPort(), isRequest ? 80 : randomPort(),
            false, true, false, false,
            random.nextInt(Integer.MAX_VALUE),
            65535,
            method, host, path, status, isRequest
        );
    }

    private static byte[] generateRawData(int size) {
        byte[] data = new byte[size];
        random.nextBytes(data);
        return data;
    }

    public static void resetCounter() { packetCounter = 1; }
}
