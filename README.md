# Packet Sniffer

A small, reproducible network-traffic inspection tool for learning how captures work:
load a `pcap`/`pcapng`, inspect packets, filter what matters, see why something was flagged, and export the evidence.

This is an **educational prototype**, not a production IDS. It handles TCP/UDP/ICMP/HTTP and three attack
scenarios; it does not do live sniffing, full protocol decoding, SIEM integration or AI detection. The full
walkthrough is in [`docs/demo.md`](docs/demo.md).

![Packet Sniffer Security tab showing a SYN flood alert with evidence](docs/packet-sniffer.png)

![Packet Sniffer Packets tab with paired process attribution](docs/packet-sniffer-packets.png)

![Packet Sniffer Guided Demo dialog](docs/packet-sniffer-guided.png)

![Packet Sniffer Sources tab with observed flow volume and flow table](docs/packet-sniffer-sources.png)

Current-build screenshots; the demo is replay-only. See [`docs/demo-script.md`](docs/demo-script.md) for a timed walkthrough and the limits to state aloud.

## The product story

**Audience:** students, hobbyists and SOC trainees learning packet analysis.

**Promise:** open a sample capture, inspect what is on the wire, spot flood/scan behaviour, click into the
evidence, and export a report.

**Demo flow:**

1. Open a sample capture or click **Load Sample…**.
2. Select a row to see the full packet detail.
3. Use the filter bar to narrow the table (protocol, IP, port, or a combination).
4. Switch to **Security**; an alert shows packet count, time window, endpoints, ports and a sample packet.
5. Use **Block Selected** (with confirmation) or **Allow Selected** for the source IP.
6. Use **File → Export …** to save packets or alerts as CSV/JSON.

the app starts in simulation mode so it can run without a capture. **Load Sample…** is the replay path;
the bundled captures are synthetic but realistic and anonymised.

## Sample captures

| File | Packets | Expected result |
|---|---:|---|
| `samples/normal.pcap` | 64 | 0 alerts (HTTP/DNS/ICMP/TLS-style browsing) |
| `samples/syn-flood.pcap` | 30 | 1 SYN flood alert from `10.0.0.50` |
| `samples/port-scan.pcap` | 14 | 1 port-scan alert from `10.0.0.77` |
| `samples/web-dns.pcap` | 54 | 0 alerts (HTTP request/response + DNS) |
| `samples/udp-flood.pcap` | 40 | 1 UDP flood alert from `10.0.0.50` (30-packet count) |
| `samples/syn-flood.pcapng` | 30 | pcapng support check; same 30 packets |
| `samples/ipv6.pcap` | 6 | IPv6 TCP/UDP traffic; 0 alerts, 0 skipped |
| `samples/local-traffic.pcap` | 7 | Loopback/link-local/private/IPv6 control; 0 alerts |
| `samples/dhcp-mdns.pcap` | 12 | DHCP/mDNS UDP control; 0 alerts |
| `samples/ssh-admin.pcap` | 8 | SSH/admin TCP control; 0 alerts |
| `samples/udp-video.pcap` | 8 | Multi-flow UDP video control; 0 alerts |
| `samples/http-keepalive.pcap` | 12 | HTTP keep-alive control; 0 alerts |
| `samples/edge.pcap` | 2 | Test fixture: 1 IPv4 TCP packet + 1 ARP frame; 1 skipped packet |

`tools/make_samples.py` regenerates the pcap files deterministically. The pcapng file is the same SYN-flood
stream in pcapng format. All captures use fixed timestamps (`2026-01-15 10:00:00` local start) and synthetic
addresses.

## Build and test

Requirements: Java 17+ and `javac`/`java`. There are no third-party dependencies.

```bash
# compile
./scripts/build.sh

# compile + run the smoke test
./scripts/test.sh

# run
java -cp out com.packetsniffer.Main

# build a runnable jar and check its help
bash scripts/package.sh
java -jar PacketSniffer.jar --help

# headless replay (same detector/export path, no Swing)
java -cp out com.packetsniffer.cli.ReplayCli \
  --capture samples/syn-flood.pcap --out cli-out --bundle cli-out/case.zip

# labeled calibration report
java -cp out com.packetsniffer.tools.CalibrationReport
java -cp out com.packetsniffer.tools.HeldOutEvaluation
```

On Windows PowerShell:

```powershell
pwsh -File scripts/build.ps1
pwsh -File scripts/test.ps1
java -cp out com.packetsniffer.Main
bash scripts/package.sh

# jpackage app-image (requires a JDK that ships jpackage; not run in this environment)
# jpackage --type app-image --name PacketSniffer --input PacketSniffer/bin \
#   --main-jar PacketSniffer.jar --main-class com.packetsniffer.Main --dest dist
```

- `tests/SmokeTest.java` covers replay parsing (pcap and pcapng), the SYN/port-scan detectors, UDP flood
  boundaries, DNS decoding, allow/block behaviour, CSV/JSON exporters, the replay engine, the headless CLI,
  case-bundle contents, detector-settings persistence, truncated-input handling, application/packet-type
  classification, paired process-attribution matching, observed-flow grouping, and the separate held-out boundary fixtures. The current suite reports **90 checks, 0 failures**.
- `scripts/package.sh` / `scripts/package.ps1` build `PacketSniffer.jar`; `java -jar PacketSniffer.jar --help`
  works. The jpackage app-image route is documented but not run here (no `jpackage` in this environment).
- `scripts/test-gui.sh` / `scripts/test-gui.ps1` run the guided-demo GUI smoke (SYN alert/30 packets,
  source flow/filter, attribution `chrome.exe (PID 4242)`). It needs a desktop session; it is not part of
  the headless `test.sh`/CI.

GitHub Actions runs the same compile/test/build steps on Windows.

## What is implemented

- **Replay first:** pcap/pcapng reader for Ethernet/IPv4/IPv6 → TCP/UDP/ICMP/HTTP; unsupported or fragmented
  records are counted and reported as skipped rather than silently lost. IPv6 TCP/UDP are supported;
  ICMPv6 is not.
- **Deterministic samples:** fixed timestamps and generation script; replay results are stable.
- **Rule detection with evidence:** per-protocol flood thresholds (SYN/UDP/ICMP/HTTP), a 10-port scan rule,
  5 s window, severity, packet count, destination, ports, and a sample packet in every alert.
- **Persistent rules:** thresholds are saved to `~/.packet-sniffer-detector.properties` and reloaded on
  startup; changing a threshold in the GUI saves it immediately. Missing or malformed values fall back to
  the built-in defaults.
- **DNS decoding:** DNS UDP messages become `DNSPacket` objects; the detail pane shows query/response,
  the query, and up to 10 A/AAAA/CNAME answers. They still count as UDP for flood rules.
- **Application / packet-type view:** the packet table has `Remote App`, `Process / Owning App`, and
  `Packet Type` columns; the detail pane also shows the local app. HTTP Host, DNS query, and well-known
  ports drive the remote app; unknown ports are not guessed. Pcap replay has no process/PID metadata, so
  local app is explicitly marked unknown rather than fabricated.
- **Observed flow view:** the new **Sources** tab groups packets by source IP, destination IP, and protocol.
  It shows a top-6 bar visual and a flow table with packet counts, source/destination port ranges, first/last
  timestamps, and byte totals. Selecting a flow and pressing **Filter packets to selected flow** applies an
  exact flow filter to the packet table. Grouping is descriptive, not proof of intent or process ownership.
- **Paired process attribution:** **File → Load Attribution Events...** loads a TSV connection log with
  start/end, PID, process/image, local/remote endpoints, protocol, and an optional VPN flag. The matcher
  joins packets to events by endpoint pair and time (either direction) and shows the owning process/PID/image.
  A synthetic `samples/http-keepalive-attribution.tsv` demo is included; without a matching log, process
  attribution is explicitly `unknown`.
- **Windows socket-table sampler:** `tools/WindowsAttributionSampler.ps1` samples `Get-NetTCPConnection`
  plus process paths, writes the 11-column TSV, and records VPN adapter/route metadata. It is TCP-only
  (`Get-NetUDPEndpoint` does not expose remote endpoints), so UDP needs ETW/EDR/manual mapping. Per-flow VPN
  is shown as `host is using VPN` when the route/interface matches a VPN adapter; otherwise it is `no` or
  `unknown`, never inferred from a destination port. Run it while capturing/playing; an old pcap with no
  matching log still cannot be attributed. Polling can miss short-lived flows and does not replace ETW/EDR.
- **Explicit response:** allowlist/ignore and block; block asks for confirmation and is not silent.
- **Export:** packets and alerts to CSV/JSON via the File menu, or through the headless CLI.
- **UI states:** loading, empty/no-results, blocked/allowed states, and correct Start/Pause/Stop/Clear labels.
- **Table safety:** the GUI shows the current capture; it does not load an unbounded live stream.
- **Large-capture paging:** the packet table renders 500 rows per page with previous/next controls; a
  600-packet UI check showed page 1/2 (500 rows) and page 2/2 (100 rows).
- **Load benchmark:** `LoadBenchmark` measured 200,000 small UDP packets in 189 ms with a 53.4 MB heap
  delta on this checkout (reader throughput only; see `docs/large-load-benchmark.txt`).
- **Headless replay:** `com.packetsniffer.cli.ReplayCli` loads a capture, runs the detector, and writes
  `packets.csv/json`, `alerts.csv/json`, and a deterministic `summary.txt` without starting Swing.
  Add `--bundle case.zip` for a self-contained ZIP with the capture, exports, summary, and SHA-256
  checksums; the GUI exposes the same action under **File → Export Case Bundle ZIP...**.

## Architecture

```
capture/PcapReader.java          pcap/pcapng → Packet list
capture/CaptureEngine.java       ingest/playback, listeners, counts
security/ThreatDetector.java     thresholds, windows, alerts, allow/block
security/ThreatAlert.java        alert + evidence payload
security/DetectorSettings.java   threshold load/save
model/ApplicationInfo.java       app/packet-type classification
model/SourceFlow.java            aggregated observed flow / port ranges
model/SourceSummary.java         packet grouping by source/destination/protocol
model/ProcessAttributionEvent.java connection/process telemetry record
model/AttributionParser.java      TSV attribution log reader
model/AttributionMatcher.java     endpoint/time packet-to-process join
tools/WindowsAttributionSampler.ps1  TCP socket/process sampler + VPN route metadata
model/*                          packet models and timestamps
gui/MainWindow.java              Swing UI, file/export/actions
gui/ExportUtil.java              CSV/JSON writers
gui/CaseBundle.java              ZIP evidence bundle + SHA-256
cli/ReplayCli.java               headless replay/export
tools/CalibrationReport.java      labeled TP/FP/FN report
tools/HeldOutEvaluation.java      separate synthetic boundary fixtures
tools/LoadBenchmark.java         capture-read timing/heap benchmark
```

Replay goes through `PcapReader` → `CaptureEngine.loadCapture` → `ThreatDetector` → GUI listeners. Detection
and parsing are independent of Swing, so the smoke test can exercise them headlessly.

## Measured results from this checkout

- `normal.pcap`: 64 packets, 0 alerts.
- `syn-flood.pcap`: 30 packets, 1 SYN flood alert (20 packets in 5 s).
- `port-scan.pcap`: 14 packets, 1 port-scan alert (10 unique ports).
- `web-dns.pcap`: 54 packets, 0 alerts.
- `udp-flood.pcap`: 40 packets, 1 UDP flood alert (30-packet count).
- `syn-flood.pcapng`: 30 packets, same alert.
- `ipv6.pcap`: 6 IPv6 TCP/UDP packets, 0 alerts, 0 skipped.
- `local-traffic.pcap`: 7 packets, 0 alerts after the loopback/link-local spoofing false-positive fix.
- `dhcp-mdns.pcap`: 12 packets, 0 alerts.
- `ssh-admin.pcap`: 8 packets, 0 alerts.
- `udp-video.pcap`: 8 packets, 0 alerts.
- `http-keepalive.pcap`: 12 packets, 0 alerts.
- `edge.pcap`: 1 decoded IPv4 packet + 1 skipped ARP frame (skipped count visible).
- Sources view on `syn-flood.pcap`: one observed flow `10.0.0.50 → 192.168.1.100` TCP, 30 packets,
  source ports `40000-40029`, destination port `80`, 600 bytes.
- Sources view on `port-scan.pcap`: one observed source `10.0.0.77` with 14 packets across destination
  ports `20-33`.
- Calibration: 3 TP / 0 FP / 0 FN on the 11-scenario labeled synthetic corpus (`docs/calibration-report.txt`).
- Held-out boundary check: 3 TP / 0 FP / 0 FN on 7 separate fixtures (19/21 SYN, 9/11 scan ports, 29/31 UDP, plus a benign 50-packet capture), including below-threshold negatives (`docs/held-out-evaluation.txt`).
- Smoke test: 90 passed, 0 failed, including block/allow, exports, CLI, case-bundle, attribution,
  observed-flow grouping, and held-out checks.

These are results on the bundled synthetic samples, not a detection-rate benchmark on real traffic.

## Limitations

- **No live capture in this prototype.** Live capture needs Npcap/WinPcap and administrator rights on Windows;
  replay was chosen as the reliable demo path. (The old simulation generator remains as a fallback.)
- HTTP is parsed from the first data segment; TLS is not decrypted, and non-HTTP protocols get limited summaries.
- No full dissector, packet reassembly, TLS decryption, SIEM export or AI/ML detection.
- The detector is calibrated against these small synthetic samples; do not read it as a production false-positive
  rate.
- DNS decoding handles the common A/AAAA/CNAME answer types in one datagram; it does not reassemble fragmented
  DNS or parse every RR type.
- Pcap/pcapng replay contains no OS process/PID data. The app is inferred from ports/HTTP Host/DNS query; the
  local sending application is shown as unknown unless a matching attribution log is loaded. The included
  Windows sampler is a TCP socket-table/process poller (not ETW/EDR, and not a packet capture); an old pcap
  without a paired log/metadata window cannot be attributed. UDP attribution is not supported by the sampler
  because `Get-NetUDPEndpoint` does not expose remote endpoints.
- The sampler polls the socket table, can miss very short flows, needs a documented clock/time basis, and is
  weaker with PID reuse, proxy/VPN paths, and containers. It is not an EDR and should not drive automatic
  blocking. VPN detection uses adapter/route-name heuristics; it is not a guarantee of tunnel mode.
- Large-capture paging limits rendered rows, but the capture is still fully read into memory; load progress/cancel
  and streaming ingestion are not implemented.
- Alert/block state is in memory and resets when the app restarts.

## Author

Built as a Java/OOP portfolio project; see the repository for source and build details.