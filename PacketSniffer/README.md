# 🛡 Java Network Packet Sniffer

A network packet analyser built in **Java** with a **Swing GUI**, demonstrating core OOP principles through a realistic cybersecurity/networking tool.

---

## 📸 Features

- **Live packet capture simulation** — TCP, UDP, ICMP and HTTP packets generated in real time
- **Colour-coded packet table** — each protocol has its own highlight colour for instant identification
- **Packet detail panel** — click any packet to see full protocol-level breakdown
- **Multi-criteria filtering** — filter by protocol, IP address, port number, or any combination
- **Capture controls** — Start, Pause/Resume, Stop, Clear with adjustable capture speed (1–20 packets/sec)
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
| **Inner classes** | `PacketTableModel` and `ProtocolColorRenderer` inside `MainWindow` |
| **Generics** | `List<Packet>`, `Consumer<Packet>`, `List<Filterable>` throughout |
| **Concurrency** | `ScheduledExecutorService` for background capture; `SwingUtilities.invokeLater()` for thread-safe GUI |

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
        │   └── PacketGenerator.java         ← Simulated packet factory
        ├── filter/
        │   └── FilterFactory.java           ← Filter strategy + composite
        ├── exception/
        │   └── CaptureException.java        ← Custom exceptions
        └── gui/
            └── MainWindow.java              ← Swing GUI, inner classes
```

---

## 🚀 How to Run

### Requirements
- Java 17 or higher (uses switch expressions and record patterns)
- No external dependencies — pure Java SE

### Compile

```bash
# From the PacketSniffer/ directory
find src -name "*.java" > sources.txt
javac -d out @sources.txt
```

### Run

```bash
java -cp out com.packetsniffer.Main
```

### Using an IDE (recommended)
1. Open the `PacketSniffer/` folder as a project in **IntelliJ IDEA** or **Eclipse**
2. Mark `src/` as the sources root
3. Run `com.packetsniffer.Main`

---

## 🎮 How to Use

1. Click **▶ Start** to begin capturing packets
2. Packets appear in the table, colour-coded by protocol:
   - 🔵 Blue = TCP
   - 🟢 Green = UDP
   - 🟡 Yellow = ICMP
   - 🟣 Purple = HTTP
3. **Click any row** to see the full packet detail in the panel below
4. Use the **Filter bar** to narrow down by protocol, IP, or port — click **Apply**
5. Adjust the **Speed** spinner to change packets per second
6. Use **⏸ Pause** / **▶ Resume** to freeze capture without losing data
7. **⏹ Stop** ends the session; **🗑 Clear** resets everything

---

## 📝 Notes

This project simulates packet capture for educational and portfolio purposes. In a production tool, the `PacketGenerator` would be replaced with a real network capture library such as [pcap4j](https://github.com/kaitoy/pcap4j), which wraps `libpcap`/`WinPcap` for live interface sniffing.

---

## 👨‍💻 Author

Built as a Java OOP portfolio project — Singapore, 2024.
