# Packet Sniffer — portfolio demo script

Target length: 60–90 seconds for the portfolio, or 2–3 minutes for a technical walkthrough.
Use the current build. The demo is replay-only: it does not capture live traffic, and the sample pcaps are synthetic.

## Prep

```bash
cd Packet-sniffing-tool
./scripts/build.sh
./scripts/test.sh          # expect PASSED: 90  FAILED: 0
java -cp out com.packetsniffer.Main
```

Open **File → Guided Demo...** and choose **SYN flood**; the dialog loads the capture, starts 20 pkt/s playback, and switches to Security. Or open `samples/syn-flood.pcap` directly, set speed to 20 pkt/s, and press **PLAY REPLAY**. For the full guided path, use **File → Guided Demo...** and try each scenario; **Attribution example** loads the paired synthetic log. After loading a flood, open the **Sources** tab to see the observed flow bar/table and use **Filter packets to selected flow**.

## 60–90 second portfolio script

1. **0:00–0:10 — What it is.**
   - Say: “This is a deterministic pcap/pcapng replay and evidence tool. It is not a live IDS or a Wireshark clone.”
   - Show the Security tab with the SYN-flood alert.
   - Do not say “live traffic,” “production detection,” or “names every process.”

2. **0:10–0:30 — Detection and evidence.**
   - Point to the alert row: 20 packets, 5-second window, `10.0.0.50 → 192.168.1.100:80`, Critical/SYN Flood.
   - Say: “The detector is threshold-based; the alert carries the count, window, endpoints and a sample packet. That evidence is the point.”
   - Optionally click **Block Selected** and show the confirmation; then undo/allow to avoid leaving the demo in a blocked state.

3. **0:30–0:50 — Inspection and attribution.**
   - Switch to Packets or load `samples/http-keepalive.pcap`.
   - Load `samples/http-keepalive-attribution.tsv` via **File → Load Attribution Events...**.
   - Point to the `Process / Owning App` column and the detail panel: `chrome.exe (PID 4242)`, image path, `attribution log`, and `no (per attribution log)` for VPN.
   - Say: “The pcap alone has no process/PID. This paired log demonstrates the correlation; the log is synthetic, not real OS telemetry.”

4. **0:50–1:10 — Export and reproducibility.**
   - Export packets/alerts to CSV/JSON, or create a case bundle with checksums.
   - Show the headless CLI or the test count:
     ```bash
     ./scripts/test.sh
     ```
   - Say: “90 checks pass on this build, including observed-flow grouping and a separate held-out boundary report; the replay and exports are deterministic.”

5. **Optional: Windows attribution (only if you have the sampler output).**
   - Show the latest `attribution-*.tsv` from `tools/WindowsAttributionSampler.ps1`.
   - Say: “This is a TCP socket-table/process sampler, not ETW/EDR. UDP is not covered; the VPN flag comes from route/interface matching, so it is evidence with limits.”

## Shot list for the portfolio

- `packet-sniffer.png` — current Security tab, one SYN-flood alert, all nine alert headers visible.
- `packet-sniffer-packets.png` — current Packets tab, 11 columns, `chrome.exe (PID 4242)` and the VPN row in the detail pane.
- `packet-sniffer-sources.png` — current Sources tab with the observed-flow bar and `10.0.0.50 → 192.168.1.100` / 30 packets row.
- Optional: case-bundle export/result window or a terminal showing `PASSED: 90  FAILED: 0` and the held-out 3/0/0 report.

## Do not claim

- live sniffing or real-time capture;
- TLS decryption, full protocol dissection, SIEM integration, or AI detection;
- production detection accuracy from the synthetic 3 TP / 0 FP / 0 FN result;
- process attribution from a pcap alone;
- that the Windows sampler is an EDR or that UDP is supported;
- that a JAR is an installer unless the jpackage/app-image build was actually run.

## If something looks wrong

- Rebuild before recording; old classes/screenshots do not match the current UI.
- Wait for the expected packet count before stopping; a partial replay can show zero alerts.
- Check that the alert table headers are visible; if not, rebuild/recapture from the current window.
- Keep the synthetic/limited labels visible in the narration and captions.