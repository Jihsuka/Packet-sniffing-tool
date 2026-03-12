package com.packetsniffer;

import com.packetsniffer.gui.MainWindow;
import javax.swing.*;

/**
 * Entry point for the Packet Sniffer application.
 */
public class Main {
    public static void main(String[] args) {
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
