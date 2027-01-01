import com.packetsniffer.gui.MainWindow;

import javax.swing.*;
import java.awt.*;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.function.BooleanSupplier;

public class GuidedDemoSmoke {
    private static Object field(Object target, Class<?> type, String name) throws Exception {
        Field f = type.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(target);
    }

    private static JDialog guidedDialog() {
        for (Window w : Window.getWindows()) {
            if (w instanceof JDialog d && "Guided Demo".equals(d.getTitle())) return d;
        }
        throw new IllegalStateException("guided dialog not found");
    }

    private static JButton button(JDialog dialog, String text) {
        for (Component c : dialog.getContentPane().getComponents()) {
            if (c instanceof JPanel p) {
                for (Component x : p.getComponents()) {
                    if (x instanceof JButton b && text.equals(b.getText())) return b;
                }
            }
        }
        throw new IllegalStateException("button not found: " + text);
    }

    private static void click(JDialog dialog, String text) {
        button(dialog, text).doClick();
    }

    private static void waitUntil(long timeoutMs, BooleanSupplier condition, String message) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) return;
            Thread.sleep(200);
        }
        throw new IllegalStateException(message);
    }

    public static void main(String[] args) throws Exception {
        MainWindow window = new MainWindow();
        window.setSize(1280, 820);
        window.setLocationRelativeTo(null);
        window.setVisible(true);
        Thread.sleep(1200);

        // SYN flood path
        Method demo = MainWindow.class.getDeclaredMethod("showGuidedDemo");
        demo.setAccessible(true);
        demo.invoke(window);
        JDialog dialog = guidedDialog();
        click(dialog, "SYN flood");
        JTabbedPane tabs = (JTabbedPane) field(window, MainWindow.class, "tabbedPane");
        JTable alertTable = (JTable) field(window, MainWindow.class, "alertTable");
        JTable packetTable = (JTable) field(window, MainWindow.class, "packetTable");
        waitUntil(20000, () -> tabs.getSelectedIndex() == 2 && alertTable.getRowCount() == 1 && packetTable.getRowCount() == 30,
            "SYN scenario did not reach Security/1 alert/30 packets");
        if (tabs.getSelectedIndex() != 2) throw new IllegalStateException("expected Security tab, got " + tabs.getSelectedIndex());
        if (alertTable.getRowCount() != 1) throw new IllegalStateException("expected 1 alert, got " + alertTable.getRowCount());
        if (packetTable.getRowCount() != 30) throw new IllegalStateException("expected 30 packets, got " + packetTable.getRowCount());

        JTable sourceTable = (JTable) field(window, MainWindow.class, "sourceTable");
        JButton filterFlowButton = (JButton) field(window, MainWindow.class, "filterFlowButton");
        tabs.setSelectedIndex(3);
        waitUntil(20000, () -> sourceTable.getRowCount() == 1, "Sources tab did not show one flow");
        if (!"10.0.0.50".equals(sourceTable.getValueAt(0, 0)))
            throw new IllegalStateException("unexpected source: " + sourceTable.getValueAt(0, 0));
        sourceTable.setRowSelectionInterval(0, 0);
        filterFlowButton.doClick();
        waitUntil(20000, () -> packetTable.getRowCount() == 30,
            "filtering to the observed flow did not show 30 packets");

        Method clearFilter = MainWindow.class.getDeclaredMethod("onClearFilter");
        clearFilter.setAccessible(true);
        clearFilter.invoke(window);

        // Attribution example path
        Method demo2 = MainWindow.class.getDeclaredMethod("showGuidedDemo");
        demo2.setAccessible(true);
        demo2.invoke(window);
        dialog = guidedDialog();
        click(dialog, "Attribution example");
        JTextArea detail = (JTextArea) field(window, MainWindow.class, "detailArea");
        waitUntil(20000, () -> tabs.getSelectedIndex() == 0 && detail.getText().contains("chrome.exe (PID 4242)"),
            "attribution example did not reach Packets/chrome.exe PID 4242");
        if (tabs.getSelectedIndex() != 0) throw new IllegalStateException("expected Packets tab, got " + tabs.getSelectedIndex());
        String text = detail.getText();
        if (!text.contains("chrome.exe (PID 4242)")) throw new IllegalStateException("attribution not shown:\n" + text.substring(0, Math.min(1000, text.length())));

        window.dispose();
        System.out.println("GUIDED DEMO OK: SYN alert/30 packets; source flow/filter; attribution chrome.exe PID 4242");
        System.exit(0);
    }
}