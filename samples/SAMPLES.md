# Sample captures

All samples are synthetic and deterministic; no live traffic or real personal data is included.

| File | Packets | Purpose | Expected |
|---|---:|---|---|
| `normal.pcap` | 64 | Mixed HTTP/DNS/ICMP/TLS-style browsing | 0 alerts |
| `syn-flood.pcap` | 30 | 30 SYNs from `10.0.0.50` to `192.168.1.100:80` | 1 SYN flood alert |
| `port-scan.pcap` | 14 | 14 SYNs to ports 20–33 from `10.0.0.77` | 1 port-scan alert |
| `web-dns.pcap` | 54 | HTTP request/response pairs plus DNS queries | 0 alerts |
| `udp-flood.pcap` | 40 | 40 UDP packets from `10.0.0.50` | 1 UDP flood alert (30 count) |
| `local-traffic.pcap` | 7 | Loopback, link-local, private, and IPv6 control traffic | 0 alerts |
| `dhcp-mdns.pcap` | 12 | DHCP broadcast and mDNS multicast UDP | 0 alerts |
| `ssh-admin.pcap` | 8 | Four SSH-style TCP sessions | 0 alerts |
| `udp-video.pcap` | 8 | Eight UDP flows to one destination | 0 alerts |
| `http-keepalive.pcap` | 12 | Six HTTP request/response pairs | 0 alerts |
| `syn-flood.pcapng` | 30 | Same SYN flood in pcapng format | pcapng reads 30 packets; 1 alert |
| `ipv6.pcap` | 6 | IPv6 TCP handshake/HTTP/UDP DNS | 0 alerts, 0 skipped |
| `edge.pcap` | 2 | 1 IPv4 TCP packet + 1 ARP frame | 1 decoded, 1 skipped |

| `eval/normal.pcap` | 50 | Held-out benign HTTP/DNS control | 0 alerts |
| `eval/syn-19.pcap` | 19 | Held-out SYN count just below 20 | 0 alerts |
| `eval/syn-21.pcap` | 21 | Held-out SYN count at/above 20 | 1 SYN flood |
| `eval/scan-9.pcap` | 9 | Held-out ports just below 10 | 0 alerts |
| `eval/scan-11.pcap` | 11 | Held-out ports at/above 10 | 1 port scan |
| `eval/udp-29.pcap` | 29 | Held-out UDP count just below 30 | 0 alerts |
| `eval/udp-31.pcap` | 31 | Held-out UDP count at/above 30 | 1 UDP flood |

`http-keepalive-attribution.tsv` is a synthetic process/connection correlation demo, not a capture: load it with
`http-keepalive.pcap` via **File → Load Attribution Events...**. It shows how start/end, PID, process/image, endpoints,
protocol, and an optional 11th `vpn` field are joined to packets. It is not real OS telemetry.

For a real TCP sample, run `tools/WindowsAttributionSampler.ps1 -OutputDirectory attribution-run -IntervalSeconds 1`
while capturing/playing, then load the newest `attribution-*.tsv`. The sampler is TCP-only (UDP endpoint tables lack remote
endpoints), is not a packet capture, and reports VPN from route/interface matching.

Start time is `2026-01-15 10:00:00` local time; the host is `192.168.1.100`; the attacker is `10.0.0.50`
(SYN flood) or `10.0.0.77` (port scan). Generate/regenerate with:

```bash
python3 tools/make_samples.py
```

`make_samples.py` writes the pcap files, `syn-flood.pcapng`, `ipv6.pcap`, `edge.pcap`, and the `eval/` held-out boundary fixtures. The tool requires Java 17+; no Python
dependencies are needed at runtime. IPv6 TCP/UDP are decoded; ICMPv6 is not.