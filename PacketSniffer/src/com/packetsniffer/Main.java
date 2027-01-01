package com.packetsniffer;

import com.packetsniffer.gui.MainWindow;
import javax.swing.*;

/**
 * Entry point for the Packet Sniffer application.
 */
public class Main {
    private static final String VERSION = "1.0";

    public static void main(String[] args) {
        if (args.length > 0 && ("--help".equals(args[0]) || "-h".equals(args[0]))) {
            System.out.println("Packet Sniffer " + VERSION);
            System.out.println("An educational Swing network-inspection prototype. Replay pcap/pcapng files; it does not capture live traffic.");
            System.out.println("GUI: java -jar PacketSniffer.jar");
            System.out.println("Headless replay: java -cp out com.packetsniffer.cli.ReplayCli --capture <file> --out <dir>");
            return;
        }
        if (args.length > 0 && ("--version".equals(args[0]) || "-v".equals(args[0]))) {
            System.out.println("Packet Sniffer " + VERSION);
            return;
        }
        // Run GUI on the Event Dispatch Thread (Swing best practice)
        SwingUtilities.invokeLater(() -> {
            try {
                // Use system look and feel for a native appearance
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception e) {
                // Fall back to default look and feel
            }
            MainWindow window = new MainWindow();
            window.setVisible(true);
        });
    }
}
