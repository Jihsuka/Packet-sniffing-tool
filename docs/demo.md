# Packet Sniffer demo

An educational, replay-only prototype. It does not capture live traffic; use the bundled samples or your own pcap/pcapng.

## Build and smoke test

```bash
./scripts/build.sh
./scripts/test.sh
```

Current suite: 75 checks, 0 failures. Build: `Build OK: out/`.

## Run the GUI

```bash
java -cp out com.packetsniffer.Main
```

Load a sample from **File → Load Sample…**, or open a pcap/pcapng with **File → Open Capture…**.
The table shows the capture size, skipped packets and reasons, and the page indicator (500 rows per page).
Click a row to see **Remote app**, **Process / Owning App**, **Local app**, and **Packet type** before the protocol detail. Remote app
uses ports/HTTP Host/DNS query; pcap replay has no process/PID, so local app is marked unknown.

To try process attribution, load `samples/http-keepalive.pcap`, replay it, then choose **File → Load Attribution Events...**
and select `samples/http-keepalive-attribution.tsv`. The table/detail should show `chrome.exe (PID 4242)` for the matched
client/server packets. The log is synthetic; it demonstrates the correlation format, not real OS telemetry.

## Expected bundled scenarios

| Sample | Packets | Expected result |
|---|---:|---|
| `normal.pcap` | 64 | 0 alerts |
| `syn-flood.pcap` | 30 | 1 SYN flood (20-packet count, 192.168.1.100:80) |
| `port-scan.pcap` | 14 | 1 port scan (10 unique ports) |
| `web-dns.pcap` | 54 | 0 alerts; DNS packets show query/answer detail |
| `udp-flood.pcap` | 40 | 1 UDP flood (30-packet count) |
| `ipv6.pcap` | 6 | 0 alerts, 0 skipped |
| `local-traffic.pcap` | 7 | 0 alerts |
| `dhcp-mdns.pcap` | 12 | 0 alerts |
| `ssh-admin.pcap` | 8 | 0 alerts |
| `udp-video.pcap` | 8 | 0 alerts |
| `http-keepalive.pcap` | 12 | 0 alerts |

## Headless replay and evidence

```bash
java -cp out com.packetsniffer.cli.ReplayCli \
  --capture samples/syn-flood.pcap --out cli-out --bundle cli-out/case.zip
```

This writes `packets.csv/json`, `alerts.csv/json`, `summary.txt`, and `case.zip`. The bundle includes the
capture, exports, a summary, and SHA-256 checksums. `ReplayCli --help` shows the full interface.

## Calibration

```bash
java -cp out com.packetsniffer.tools.CalibrationReport
```

Result on this checkout: 3 true positives, 0 false positives, 0 false negatives on the labeled synthetic
corpus (`docs/calibration-report.txt`). This is not a real-traffic detection-rate benchmark.

## Packaging

```bash
bash scripts/package.sh          # builds PacketSniffer.jar and checks --help
java -jar PacketSniffer.jar --help
```

The jar is runnable with `java -jar PacketSniffer.jar`. A jpackage app-image can be produced with a JDK that
includes `jpackage`; it was not available in this environment, so that path is documented, not claimed as run.

## Honest limits

- No live capture; replay is the demo path.
- Thresholds persist in `~/.packet-sniffer-detector.properties`; alert/block state is memory-only.
- DNS handles common A/AAAA/CNAME answers in one datagram; no fragmentation/RR-type coverage.
- Large captures are fully buffered; paging limits rendered rows, not memory, and load progress/cancel is not implemented.
- Synthetic samples are not a production detection-rate benchmark.