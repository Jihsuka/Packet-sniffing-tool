# Packet Sniffer demo

An educational, replay-only prototype. It does not capture live traffic; use the bundled samples or your own pcap/pcapng.

Current screenshots: [`Security tab`](packet-sniffer.png), [`Packets tab with paired attribution`](packet-sniffer-packets.png), the [`Guided Demo dialog`](packet-sniffer-guided.png), and the [`Sources tab`](packet-sniffer-sources.png). A timed demo script is in [`demo-script.md`](demo-script.md). The held-out boundary report is [`held-out-evaluation.txt`](held-out-evaluation.txt) (3 TP / 0 FP / 0 FN on 7 separate synthetic fixtures; not a real-traffic benchmark).

## Build and smoke test

```bash
./scripts/build.sh
./scripts/test.sh
```

Current suite: 90 checks, 0 failures. Build: `Build OK: out/`. Use **File → Guided Demo...** for the one-click scenario flow; it is replay-only and synthetic.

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
client/server packets. The log is synthetic; it demonstrates the correlation format, not real OS telemetry. The optional 11th
`vpn` column accepts `true`/`false` or `1`/`0`; when true, the row/detail shows `host is using VPN`, and
when omitted it shows `unknown (no capture metadata)`.

### Windows socket-table sampler

On Windows, `tools/WindowsAttributionSampler.ps1` samples `Get-NetTCPConnection` plus process paths, writes
an 11-column TSV, and records VPN adapter/route metadata:

```powershell
powershell -ExecutionPolicy Bypass -File tools/WindowsAttributionSampler.ps1 `
  -OutputDirectory attribution-run -IntervalSeconds 1
```

Run it while you capture/play traffic, then stop it; on exit it flushes open connections. Load the latest
`attribution-*.tsv` with **File → Load Attribution Events...**. `-DurationSeconds N` gives a bounded run
(for tests/quick checks); `--Once` emits only the current TCP snapshot and is useful for a smoke test, not history. This is TCP-only: `Get-NetUDPEndpoint` does not expose remote
endpoints, so UDP attribution still needs ETW/EDR/manual mapping. VPN flags come from route/interface-name
matching; that is evidence, but not a tunnel guarantee. The sampler is not a packet capture and does not
replace live capture. An old pcap with no matching log/metadata remains process-`unknown`.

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

- No live capture in the app; replay is the demo path. The Windows sampler is telemetry, not a capture.
- The Windows sampler is TCP-only and polls the socket table; short flows, PID reuse, proxy/VPN paths, and
  containers can weaken attribution. UDP needs ETW/EDR/manual mapping. VPN matching is adapter/route-based.
- Thresholds persist in `~/.packet-sniffer-detector.properties`; alert/block state is memory-only.
- DNS handles common A/AAAA/CNAME answers in one datagram; no fragmentation/RR-type coverage.
- Large captures are fully buffered; paging limits rendered rows, not memory, and load progress/cancel is not implemented.
- Synthetic samples are not a production detection-rate benchmark.