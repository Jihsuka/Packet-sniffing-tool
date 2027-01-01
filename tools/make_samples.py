#!/usr/bin/env python3
"""Generate small, deterministic pcap samples for the packet sniffer demo."""
import os
import socket
import struct
from datetime import datetime, timedelta

OUT = os.path.join(os.path.dirname(__file__), "..", "samples")
os.makedirs(OUT, exist_ok=True)

START = datetime(2026, 1, 15, 10, 0, 0)
LOCAL = "192.168.1.100"
LOCAL6 = "2001:db8::100"
LOCAL_MAC = "02:00:00:00:00:01"
REMOTE_MAC = "02:00:00:00:00:02"


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip(src, dst, proto, payload):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, 64, proto, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport, dport, flags, seq=1, ack=1, payload=b""):
    off_flags = (5 << 12) | flags
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    return hdr + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(itype, code, payload=b""):
    return struct.pack("!BBHHH", itype, code, 0, 1, 1) + payload


def ether(src_mac, dst_mac, ethertype, payload):
    smac = bytes(int(x, 16) for x in src_mac.split(":"))
    dmac = bytes(int(x, 16) for x in dst_mac.split(":"))
    return dmac + smac + struct.pack("!H", ethertype) + payload


def ip6(src, dst, proto, payload):
    total = 40 + len(payload)
    hdr = struct.pack("!IHBB", 0x60000000, total, proto, 64)
    hdr += socket.inet_pton(socket.AF_INET6, src)
    hdr += socket.inet_pton(socket.AF_INET6, dst)
    return hdr + payload


def ether6(src_mac, dst_mac, payload):
    return ether(src_mac, dst_mac, 0x86dd, payload)


def http_request(host, path, sport):
    body = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: demo\r\n\r\n".encode()
    return tcp(sport, 80, 0x18, payload=body)


def http_response(host, sport, status=200):
    body = b"OK"
    txt = f"HTTP/1.1 {status} OK\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    return tcp(80, sport, 0x18, payload=txt)


def write_pcapng(name, packets):
    path = os.path.join(OUT, name)
    out = (struct.pack("<II", 0x0A0D0D0A, 28)
           + struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
           + struct.pack("<I", 28))
    out += (struct.pack("<II", 0x00000001, 20)
            + struct.pack("<II", 1, 65535)
            + struct.pack("<I", 20))
    for ts, pkt in packets:
        ts_us = int(ts.timestamp() * 1_000_000)
        body = (struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, len(pkt), len(pkt))
                + pkt)
        body += b"\x00" * ((-len(body)) % 4)
        total = len(body) + 12
        out += struct.pack("<II", 0x00000006, total) + body + struct.pack("<I", total)
    with open(path, "wb") as f:
        f.write(out)
    print(path, len(packets))


def write_pcap(name, packets):
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, pkt in packets:
            f.write(struct.pack("<IIII", int(ts.timestamp()), int(ts.microsecond), len(pkt), len(pkt)))
            f.write(pkt)
    print(path, len(packets))


def normal():
    packets = []
    t = START
    def add(dt, pkt):
        nonlocal t
        packets.append((dt, pkt))
        t = dt + timedelta(milliseconds=120)

    # A mix of HTTP, DNS, ICMP and TLS/alt-HTTPS traffic.
    for i in range(12):
        host = ["example.com", "github.com", "pypi.org", "news.ycombinator.com"][i % 4]
        path = ["/", "/about", "/api/status", "/search?q=test"][i % 4]
        sport = 40000 + i
        add(t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800, ip(LOCAL, "151.101.1.140", 6, http_request(host, path, sport))))
        add(t, ether(REMOTE_MAC, LOCAL_MAC, 0x0800, ip("151.101.1.140", LOCAL, 6, http_response(host, sport))))
    for i in range(10):
        add(t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800, ip(LOCAL, "8.8.8.8", 17, udp(53000 + i, 53, b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"))))
    for i in range(8):
        add(t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800, ip(LOCAL, "1.1.1.1", 1, icmp(8, 0, b"ping"))))
    for i in range(8):
        add(t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800, ip(LOCAL, "142.250.80.46", 6, tcp(50000 + i, 443, 0x02))))
        add(t + timedelta(milliseconds=20), ether(REMOTE_MAC, LOCAL_MAC, 0x0800, ip("142.250.80.46", LOCAL, 6, tcp(443, 50000 + i, 0x12))))
    for i in range(6):
        add(t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800, ip(LOCAL, "104.244.42.1", 17, udp(51000 + i, 8080, b"data"))))
    write_pcap("normal.pcap", packets)


def syn_flood():
    packets = []
    t = START
    for i in range(30):
        packets.append((t + timedelta(milliseconds=8 * i),
                        ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                              ip("10.0.0.50", LOCAL, 6, tcp(40000 + i, 80, 0x02)))))
    write_pcap("syn-flood.pcap", packets)
    write_pcapng("syn-flood.pcapng", packets)


def port_scan():
    packets = []
    t = START
    for i in range(14):
        packets.append((t + timedelta(milliseconds=60 * i),
                        ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                              ip("10.0.0.77", LOCAL, 6, tcp(55000 + i, 20 + i, 0x02)))))
    write_pcap("port-scan.pcap", packets)


def local_traffic():
    packets = []
    t = START
    def add(dt, pkt):
        packets.append((dt, pkt))

    add(t, ether(LOCAL_MAC, LOCAL_MAC, 0x0800,
        ip("127.0.0.1", "127.0.0.1", 6, tcp(40000, 80, 0x02))))
    add(t + timedelta(milliseconds=20), ether(LOCAL_MAC, LOCAL_MAC, 0x0800,
        ip("127.0.0.1", "127.0.0.1", 6, tcp(80, 40000, 0x12))))
    add(t + timedelta(milliseconds=40), ether(LOCAL_MAC, LOCAL_MAC, 0x0800,
        ip("127.0.0.1", "127.0.0.1", 6, tcp(40000, 80, 0x10))))
    add(t + timedelta(milliseconds=60), ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
        ip("169.254.1.10", "169.254.1.20", 17, udp(50000, 53, b"L" * 16))))
    add(t + timedelta(milliseconds=80), ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
        ip("10.0.0.5", "192.168.1.100", 6, tcp(41000, 22, 0x02))))
    add(t + timedelta(milliseconds=100), ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
        ip("10.0.0.5", "192.168.1.100", 6, tcp(22, 41000, 0x12))))
    add(t + timedelta(milliseconds=120), ether6(LOCAL_MAC, REMOTE_MAC,
        ip6("2001:db8::100", "2001:db8::10", 6, tcp(42000, 443, 0x02))))
    write_pcap("local-traffic.pcap", packets)


def dhcp_mdns():
    packets = []
    t = START
    for i in range(6):
        packets.append((t + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "255.255.255.255", 17, udp(68, 67, b"D" * 20)))))
    for i in range(6):
        packets.append((t + timedelta(milliseconds=200 + 100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "224.0.0.251", 17, udp(5353, 5353, b"M" * 20)))))
    write_pcap("dhcp-mdns.pcap", packets)


def ssh_admin():
    packets = []
    t = START
    for i in range(4):
        packets.append((t + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "10.0.0.20", 6, tcp(40000 + i, 22, 0x02)))))
        packets.append((t + timedelta(milliseconds=120 + 100 * i),
            ether(REMOTE_MAC, LOCAL_MAC, 0x0800,
                ip("10.0.0.20", LOCAL, 6, tcp(22, 40000 + i, 0x12)))))
    write_pcap("ssh-admin.pcap", packets)


def udp_video():
    packets = []
    t = START
    for i in range(8):
        packets.append((t + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "10.0.0.30", 17, udp(40000 + i, 4000 + i, b"V" * 64)))))
    write_pcap("udp-video.pcap", packets)


def http_keepalive():
    packets = []
    t = START
    for i in range(6):
        packets.append((t + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "151.101.1.140", 6, http_request("example.com", "/", 40000 + i)))))
        packets.append((t + timedelta(milliseconds=120 + 100 * i),
            ether(REMOTE_MAC, LOCAL_MAC, 0x0800,
                ip("151.101.1.140", LOCAL, 6, http_response("example.com", 40000 + i)))))
    write_pcap("http-keepalive.pcap", packets)


def udp_flood():
    packets = []
    t = START
    for i in range(40):
        packets.append((t + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip("10.0.0.50", "192.168.1.100", 17,
                   udp(50000 + i, 53000, b"U" * 32)))))
    write_pcap("udp-flood.pcap", packets)


def ipv6():
    packets = []
    t = START
    def add(dt, pkt):
        nonlocal t
        packets.append((dt, pkt))
        t = dt + timedelta(milliseconds=20)

    server6 = "2001:db8::10"
    dns6 = "2001:4860:4860::8888"
    sport = 42000
    add(t, ether6(LOCAL_MAC, REMOTE_MAC, ip6(LOCAL6, server6, 6, tcp(sport, 443, 0x02))))
    add(t, ether6(REMOTE_MAC, LOCAL_MAC, ip6(server6, LOCAL6, 6, tcp(443, sport, 0x12))))
    add(t, ether6(LOCAL_MAC, REMOTE_MAC, ip6(LOCAL6, server6, 6, tcp(sport, 443, 0x10))))
    add(t, ether6(LOCAL_MAC, REMOTE_MAC, ip6(LOCAL6, server6, 6, http_request("example.com", "/", sport))))
    add(t, ether6(REMOTE_MAC, LOCAL_MAC, ip6(server6, LOCAL6, 6, http_response("example.com", sport))))
    dns = udp(53000, 53, b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
    add(t, ether6(LOCAL_MAC, REMOTE_MAC, ip6(LOCAL6, dns6, 17, dns)))
    write_pcap("ipv6.pcap", packets)


def edge():
    packets = []
    t = START
    packets.append((t, ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
        ip(LOCAL, "151.101.1.140", 6, tcp(40000, 80, 0x02)))))
    arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
           + bytes.fromhex(LOCAL_MAC.replace(":", ""))
           + bytes([2])
           + bytes.fromhex(REMOTE_MAC.replace(":", ""))
           + bytes(4))
    packets.append((t + timedelta(milliseconds=10),
                    ether(LOCAL_MAC, REMOTE_MAC, 0x0806, arp)))
    write_pcap("edge.pcap", packets)


def web_dns():
    packets = []
    t = START
    for i in range(18):
        sport = 41000 + i
        packets.append((t + timedelta(milliseconds=100 * i),
                        ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                              ip(LOCAL, "151.101.1.140", 6, http_request("example.com", "/page", sport)))))
        packets.append((t + timedelta(milliseconds=100 * i + 20),
                        ether(REMOTE_MAC, LOCAL_MAC, 0x0800,
                              ip("151.101.1.140", LOCAL, 6, http_response("example.com", sport)))))
    for i in range(18):
        dns = udp(53000 + i, 53, b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
        packet = ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                       ip(LOCAL, "8.8.8.8", 17, dns))
        packets.append((t + timedelta(milliseconds=2000 + 80 * i), packet))
    write_pcap("web-dns.pcap", packets)


def heldout_evaluation():
    """Separate synthetic fixtures for a held-out boundary check."""
    eval_dir = os.path.join(OUT, "eval")
    os.makedirs(eval_dir, exist_ok=True)

    def attack(name, count, ports=None, kind="syn"):
        packets = []
        base = START
        for i in range(count):
            if kind == "syn":
                packets.append((base + timedelta(milliseconds=8 * i),
                    ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                        ip("10.0.0.50", LOCAL, 6, tcp(40000 + i, 80, 0x02)))))
            elif kind == "scan":
                packets.append((base + timedelta(milliseconds=60 * i),
                    ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                        ip("10.0.0.77", LOCAL, 6, tcp(55000 + i, 20 + i, 0x02)))))
            else:
                packets.append((base + timedelta(milliseconds=100 * i),
                    ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                        ip("10.0.0.50", LOCAL, 17,
                           udp(50000 + i, 53000, b"U" * 32)))))
        write_pcap(os.path.join("eval", name), packets)

    attack("syn-19.pcap", 19, kind="syn")
    attack("syn-21.pcap", 21, kind="syn")
    attack("scan-9.pcap", 9, kind="scan")
    attack("scan-11.pcap", 11, kind="scan")
    attack("udp-29.pcap", 29, kind="udp")
    attack("udp-31.pcap", 31, kind="udp")

    packets = []
    base = START
    for i in range(20):
        packets.append((base + timedelta(milliseconds=100 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "151.101.1.140", 6,
                   http_request("example.com", "/", 40000 + i)))))
        packets.append((base + timedelta(milliseconds=100 * i + 20),
            ether(REMOTE_MAC, LOCAL_MAC, 0x0800,
                ip("151.101.1.140", LOCAL, 6,
                   http_response("example.com", 40000 + i)))))
    for i in range(10):
        packets.append((base + timedelta(milliseconds=2000 + 80 * i),
            ether(LOCAL_MAC, REMOTE_MAC, 0x0800,
                ip(LOCAL, "8.8.8.8", 17,
                   udp(53000 + i, 53, b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")))))
    write_pcap(os.path.join("eval", "normal.pcap"), packets)


if __name__ == "__main__":
    normal()
    syn_flood()
    port_scan()
    web_dns()
    local_traffic()
    dhcp_mdns()
    ssh_admin()
    udp_video()
    http_keepalive()
    udp_flood()
    ipv6()
    edge()
    heldout_evaluation()