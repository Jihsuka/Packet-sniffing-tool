# 🛡 Java Network Packet Sniffer

A network packet analyser built in **Java** with a **Swing GUI**, demonstrating core OOP principles through a
realistic cybersecurity/networking tool. The primary mode is **pcap/pcapng replay**; live capture is not
implemented in this educational prototype.

---

## 📸 Features

- **pcap/pcapng replay** — load a capture or choose one of the bundled samples; packets are parsed from
  Ethernet/IPv4/IPv6 into TCP, UDP, ICMP and HTTP models. IPv6 TCP/UDP are supported; ICMPv6 is not.
  Skipped frames are counted and shown in the status/detail pane.
- **Live packet capture simulation** — TCP, UDP, ICMP and HTTP packets generated in real time as a fallback
- **Colour-coded packet table** — each protocol has its own highlight colour for instant identification
- **Headless replay/CLI:** run `com.packetsniffer.cli.ReplayCli` with `--capture` and `--out` to produce
  packets/alerts CSV+JSON and a summary without starting Swing; add `--bundle case.zip` for a ZIP with
  the capture, exports, summary, and SHA-256 checksums.
- **Case bundles:** GUI **File → Export Case Bundle ZIP...** includes the capture, full/filtered packet
  exports, alert exports, summary, and checksums.
- **Paging / benchmark:** the packet table renders 500 rows per page with previous/next controls;
  `LoadBenchmark` reports read throughput and heap delta for large captures.
- **Calibration:** 11 labeled synthetic scenarios with `com.packetsniffer.tools.CalibrationReport`
  (3 TP / 0 FP / 0 FN on this checkout); the report is in `docs/calibration-report.txt`.
- **Persistent thresholds:** saved to `~/.packet-sniffer-detector.properties` and reloaded at startup;
  malformed/missing values fall back to defaults. The GUI saves on each threshold change.
- **DNS decoding:** DNS UDP packets are `DNSPacket` instances and show query/response, query, and A/AAAA/CNAME
  answers in the detail pane; they still count as UDP for flood rules.
- **Application/packet-type view:** table columns for `Remote App`, `Process / Owning App`, and `Packet Type`, plus a detail header
  showing process/image, remote app, local app, and packet type. Ports/HTTP Host/DNS query drive the remote app; pcap replay
  has no process/PID, so local app is marked unknown.
- **Paired attribution:** **File → Load Attribution Events...** reads a TSV connection log and joins packets to PID/process/image
  by endpoint pair and time (either direction). The optional 11th `vpn` column (`true`/`false`/`1`/`0`) makes the detail show
  `host is using VPN`, or `unknown (no capture metadata)` when omitted. A synthetic `http-keepalive-attribution.tsv` demo
  is included; without a log, process attribution is explicitly unknown.
- **Windows sampler:** `tools/WindowsAttributionSampler.ps1` samples TCP socket/process state and writes the same TSV plus
  metadata; it is TCP-only because UDP endpoint tables do not expose remote endpoints, and it is not ETW/EDR or a packet capture.
  VPN flags use route/interface matching, not a tunnel guarantee.
- **Packet detail panel** — click any packet to see full protocol-level breakdown
- **Multi-criteria filtering** — filter by protocol, IP address, port number, or any combination
- **Capture controls** — Start/Pause/Resume/Stop/Clear with adjustable replay speed (1–20 packets/sec)
- **Alert evidence** — packet count, 5 s window, destination, ports, severity and a sample packet
- **Explicit allowlist/block** — block asks for confirmation; allowlist/ignore removes the block
- **Export** — packets and alerts to CSV or JSON from the File menu
- **Live statistics bar** — running count of total packets and per-protocol breakdown

---

## 🧱 OOP Concepts Demonstrated

| Concept | Where |
|---|---|
| **Abstract class** | `Packet.java` — base class with abstract `getProtocol()`, `getSummary()`, `getDetailInfo()` |
| **Inheritance** | `TCPPacket`, `UDPPacket`, `ICMPPacket` extend `Packet`; `HTTPPacket` extends `TCPPacket` (multi-level) |
| **Polymorphism** | `CaptureEngine` stores `List<Packet>`; GUI renders any subtype without knowing the concrete class |
| **Interface** | `Filterable` — contract implemented by `ProtocolFilter`, `IPFilter`, `PortFilter`, `CompositeFilter` |
| **Encapsulation** | All model fields are `private` with public getters; no direct field access |
| **Abstract methods** | `getProtocol()`, `getSummary()`, `getDetailInfo()` defined in `Packet`, implemented differently per subtype |
| **Enum** | `ICMPPacket.ICMPType`, `HTTPPacket.HttpMethod`, `CaptureEngine.CaptureState` |
| **Custom exceptions** | `CaptureException`, `InvalidFilterException`, `PacketParseException` |
| **Observer pattern** | `CaptureEngine` notifies registered `Consumer<Packet>` listeners when a packet is captured |
| **Factory pattern** | `FilterFactory` creates filter objects; `PacketGenerator` creates packet subtypes |
| **Composite pattern** | `CompositeFilter` combines multiple `Filterable` instances with AND logic |
| **Inner classes** | `PacketTableModel`, `ProtocolColorRenderer` and `FlatButton` inside `MainWindow` |
| **Generics** | `List<Packet>`, `Consumer<Packet>`, `List<Filterable>` throughout |
| **Concurrency** | `ScheduledExecutorService` for background capture/replay; `SwingUtilities.invokeLater()` for thread-safe GUI |

---

## 🏗 Project Structure

```
PacketSniffer/
└── src/
    └── com/packetsniffer/
        ├── Main.java                        ← Entry point
        ├── model/
        │   ├── Packet.java                  ← Abstract base class
        │   ├── TCPPacket.java               ← Extends Packet
        │   ├── UDPPacket.java               ← Extends Packet
        │   ├── ICMPPacket.java              ← Extends Packet
        │   └── HTTPPacket.java              ← Extends TCPPacket (multi-level)
        ├── capture/
        │   ├── CaptureEngine.java           ← Core engine, observer pattern
        │   ├── PcapReader.java               ← pcap/pcapng → Packet list
        │   └── PacketGenerator.java          ← Simulated packet factory
        ├── filter/
        │   └── FilterFactory.java           ← Filter strategy + composite
        ├── exception/
        │   └── CaptureException.java        ← Custom exceptions
        ├── gui/
        │   ├── MainWindow.java              ← Swing GUI, inner classes
        │   └── ExportUtil.java              ← CSV/JSON exporters
        └── security/
            ├── ThreatDetector.java          ← thresholds/windows/alerts
            └── ThreatAlert.java             ← alert + evidence
```

Root-level files:

```
README.md                  ← overview, samples, build/test, limits
tests/SmokeTest.java       ← dependency-free test suite
scripts/build.sh/.ps1      ← compile
scripts/test.sh/.ps1       ← compile + test
.github/workflows/build.yml
samples/*.pcap, *.pcapng   ← bundled deterministic samples
tools/make_samples.py      ← deterministic sample generator
```

---

## 🚀 How to Run

### Requirements
- Java 17 or higher (uses switch expressions and record patterns)
- No external dependencies — pure Java SE

### Compile / test / run

From the repository root:

```bash
./scripts/build.sh
./scripts/test.sh
java -cp out com.packetsniffer.Main
```

PowerShell:

```powershell
pwsh -File scripts/build.ps1
pwsh -File scripts/test.ps1
java -cp out com.packetsniffer.Main
```

The smoke test covers pcap/pcapng parsing, both detector rules, allow/block, exports and the replay engine.

### Using an IDE (recommended)
1. Open the repository root as a project in **IntelliJ IDEA** or **Eclipse**
2. Mark `PacketSniffer/src/` as the sources root
3. Run `com.packetsniffer.Main`

---

## 🎮 How to Use

1. Click **File → Load Sample…** (or **Open Capture…**) to load a pcap/pcapng.
2. Select a row to see the full packet detail in the panel below.
3. Use the **Filter bar** to narrow down by protocol, IP, or port — click **Apply**.
4. Adjust the **Speed** spinner (1–20 packets/sec) and click **PLAY REPLAY** to step through the capture.
5. Use **⏸ Pause** / **▶ Resume** to freeze replay without losing data; **⏹ Stop** ends it; **🗑 Clear** resets.
6. Switch to the **Security** tab to see alerts. Use **Block Selected** (confirmation required) or
   **Allow Selected** to change the source IP's policy.
7. Use **File → Export Packets/…** or **Export Alerts/…** to save CSV/JSON.

Protocol colours: 🔵 TCP, 🟢 UDP, 🟡 ICMP, 🟣 HTTP.

The bundled samples are listed in `samples/SAMPLES.md`; `tools/make_samples.py` regenerates them.

---

## 📝 Notes

This project uses synthetic captures for educational and portfolio purposes. Live capture is deliberately out
of scope for this prototype: on Windows it needs Npcap/WinPcap and administrator rights and is fragile in a
portfolio demo. The simulation generator remains only as a fallback when no capture is loaded.

Detection thresholds are intentionally simple and calibrated against the bundled samples. HTTP is parsed from
the first data segment; TLS is not decrypted. This is not a production IDS, SIEM or full protocol dissector.

---

## 👨‍💻 Author

Built as a Java OOP portfolio project.