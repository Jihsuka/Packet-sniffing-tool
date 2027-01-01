package com.packetsniffer.gui;

import com.packetsniffer.capture.CaptureEngine;
import com.packetsniffer.filter.FilterFactory;
import com.packetsniffer.filter.Filterable;
import com.packetsniffer.model.*;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.ThreatLevel;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.*;
import java.util.List;

public class MainWindow extends JFrame {

    private final CaptureEngine engine = new CaptureEngine();

    //Packets
    private JTable packetTable;
    private PacketTableModel tableModel;
    private JTextArea detailArea;

    //IP Addresses
    private JTable ipTable;
    private IPTableModel ipTableModel;

    //Cybersecurity
    private JTable alertTable;
    private AlertTableModel alertTableModel;
    private JList<String> blockedIPList;
    private DefaultListModel<String> blockedIPModel;
    private JLabel alertCountLabel, blockedCountLabel;

    //Control
    private JLabel statusLabel, statsLabel;
    private JTabbedPane tabbedPane;
    private JButton startBtn, pauseBtn, stopBtn, clearBtn;
    private JComboBox<String> protocolFilter;
    private JTextField ipFilter, portFilter;
    private JSpinner rateSpinner;

    //Color scheme
    private static final Color C_TCP   = new Color(220, 240, 255);
    private static final Color C_UDP   = new Color(215, 250, 215);
    private static final Color C_ICMP  = new Color(255, 252, 200);
    private static final Color C_HTTP  = new Color(245, 215, 255);
    private static final Color C_OTHER = Color.WHITE;

    //Rough estimation of geolocation
    private static final Map<String, String[]> GEO_DB = new HashMap<>();
    static {
        GEO_DB.put("192.168", new String[]{"Singapore", "SG"});
        GEO_DB.put("10.0",    new String[]{"Private Network", "--"});
        GEO_DB.put("172.16",  new String[]{"Private Network", "--"});
        GEO_DB.put("8.8",     new String[]{"United States", "US"});
        GEO_DB.put("1.1",     new String[]{"Australia",     "AU"});
        GEO_DB.put("142.250", new String[]{"United States", "US"});
        GEO_DB.put("104.244", new String[]{"United States", "US"});
        GEO_DB.put("151.101", new String[]{"United States", "US"});
        GEO_DB.put("127",     new String[]{"Localhost",     "--"});
    }

    //Port-to-application mapping
    private static final Map<Integer, String> APP_MAP = new HashMap<>();
    static {
        APP_MAP.put(80,   "HTTP / Web Browser");
        APP_MAP.put(443,  "HTTPS / Web Browser");
        APP_MAP.put(8080, "HTTP Alt / Dev Server");
        APP_MAP.put(22,   "SSH / Terminal");
        APP_MAP.put(53,   "DNS / Resolver");
        APP_MAP.put(25,   "SMTP / Email Client");
        APP_MAP.put(110,  "POP3 / Email Client");
        APP_MAP.put(143,  "IMAP / Email Client");
        APP_MAP.put(3306, "MySQL / Database");
        APP_MAP.put(5432, "PostgreSQL / Database");
        APP_MAP.put(21,   "FTP / File Transfer");
        APP_MAP.put(3389, "RDP / Remote Desktop");
        APP_MAP.put(67,   "DHCP / Network");
        APP_MAP.put(68,   "DHCP / Network");
    }

    public MainWindow() {
        setTitle("Java Network Packet Sniffer");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1280, 820);
        setMinimumSize(new Dimension(1050, 680));
        setLocationRelativeTo(null);
        buildUI();
        registerEngineListener();
        registerSecurityListener();
    }

    //User interface

    private void buildUI() {
        setLayout(new BorderLayout(0, 0));
        add(buildControlPanel(), BorderLayout.NORTH);
        add(buildTabs(),         BorderLayout.CENTER);
        add(buildStatusBar(),    BorderLayout.SOUTH);
    }

    //Start point
    private JPanel buildControlPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(new Color(230, 230, 235));
        panel.setBorder(BorderFactory.createMatteBorder(0, 0, 2, 0, new Color(180, 180, 190)));
        panel.add(buildButtonRow(), BorderLayout.NORTH);
        panel.add(buildFilterRow(), BorderLayout.SOUTH);
        return panel;
    }

    private JPanel buildButtonRow() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 8));
        row.setBackground(new Color(230, 230, 235));

        startBtn = makeBtn("  START  ", new Color(0, 130, 0),   Color.WHITE, 15);
        pauseBtn = makeBtn("  PAUSE  ", new Color(160, 100, 0), Color.WHITE, 15);
        stopBtn  = makeBtn("  STOP   ", new Color(170, 0, 0),   Color.WHITE, 15);
        clearBtn = makeBtn("  CLEAR  ", new Color(70, 70, 80),  Color.WHITE, 15);

        pauseBtn.setEnabled(false);
        stopBtn.setEnabled(false);

        startBtn.addActionListener(e -> onStart());
        pauseBtn.addActionListener(e -> onPause());
        stopBtn.addActionListener(e  -> onStop());
        clearBtn.addActionListener(e -> onClear());

        row.add(startBtn);
        row.add(pauseBtn);
        row.add(stopBtn);
        row.add(clearBtn);

        //Separator
        JSeparator sep = new JSeparator(SwingConstants.VERTICAL);
        sep.setPreferredSize(new Dimension(2, 36));
        sep.setForeground(new Color(160, 160, 170));
        row.add(sep);

        //Speed
        JLabel speedLbl = new JLabel("Speed (pkt/s):");
        speedLbl.setFont(new Font("SansSerif", Font.BOLD, 12));
        speedLbl.setForeground(new Color(40, 40, 50));
        rateSpinner = new JSpinner(new SpinnerNumberModel(3, 1, 20, 1));
        rateSpinner.setPreferredSize(new Dimension(65, 32));
        rateSpinner.setFont(new Font("SansSerif", Font.PLAIN, 13));
        row.add(speedLbl);
        row.add(rateSpinner);

        // Colour legend
        JSeparator sep2 = new JSeparator(SwingConstants.VERTICAL);
        sep2.setPreferredSize(new Dimension(2, 36));
        sep2.setForeground(new Color(160, 160, 170));
        row.add(sep2);
        row.add(chip(C_TCP,   "TCP"));
        row.add(chip(C_UDP,   "UDP"));
        row.add(chip(C_ICMP,  "ICMP"));
        row.add(chip(C_HTTP,  "HTTP"));

        return row;
    }

    private JPanel buildFilterRow() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 6));
        row.setBackground(new Color(215, 215, 222));
        row.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(180, 180, 190)));

        JLabel lbl = new JLabel("FILTER:");
        lbl.setFont(new Font("SansSerif", Font.BOLD, 12));
        lbl.setForeground(new Color(40, 40, 90));
        row.add(lbl);

        protocolFilter = new JComboBox<>(new String[]{"All Protocols","TCP","UDP","ICMP","HTTP"});
        protocolFilter.setFont(new Font("SansSerif", Font.PLAIN, 12));
        protocolFilter.setPreferredSize(new Dimension(130, 30));
        row.add(fieldLabel("Protocol:"));
        row.add(protocolFilter);

        ipFilter = new JTextField(12);
        ipFilter.setFont(new Font("Monospaced", Font.PLAIN, 12));
        ipFilter.setToolTipText("Partial IP match on source or destination");
        row.add(fieldLabel("IP:"));
        row.add(ipFilter);

        portFilter = new JTextField(6);
        portFilter.setFont(new Font("Monospaced", Font.PLAIN, 12));
        portFilter.setToolTipText("TCP/UDP port number e.g. 80");
        row.add(fieldLabel("Port:"));
        row.add(portFilter);

        JButton applyBtn = makeBtn(" Apply Filter ", new Color(0, 100, 190), Color.WHITE, 12);
        JButton resetBtn = makeBtn(" Reset Filter ", new Color(100, 100, 110), Color.WHITE, 12);
        applyBtn.addActionListener(e -> onApplyFilter());
        resetBtn.addActionListener(e -> onClearFilter());
        row.add(applyBtn);
        row.add(resetBtn);

        return row;
    }

    //Main
    private JTabbedPane buildTabs() {
        tabbedPane = new JTabbedPane(JTabbedPane.TOP);
        tabbedPane.setFont(new Font("SansSerif", Font.BOLD, 13));
        tabbedPane.addTab("  Packets  ",    buildPacketTab());
        tabbedPane.addTab("  IP Tracker  ", buildIPTrackerTab());
        tabbedPane.addTab("  Security  ",   buildSecurityTab());
        return tabbedPane;
    }

    //Packets
    private JSplitPane buildPacketTab() {
        tableModel  = new PacketTableModel();
        packetTable = new JTable(tableModel);
        packetTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTable.setRowHeight(24);
        packetTable.setFont(new Font("Monospaced", Font.PLAIN, 12));
        styleHeader(packetTable);
        packetTable.setDefaultRenderer(Object.class, new ProtocolColorRenderer());
        packetTable.setGridColor(new Color(200, 200, 200));
        packetTable.setShowGrid(true);

        int[] widths = {45, 90, 65, 125, 125, 60, 130, 120, 300};
        for (int i = 0; i < widths.length; i++)
            packetTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        packetTable.getColumnModel().getColumn(0).setMaxWidth(55);
        packetTable.getColumnModel().getColumn(2).setMaxWidth(70);
        packetTable.getColumnModel().getColumn(5).setMaxWidth(70);

        packetTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) onPacketSelected();
        });

        JScrollPane tableScroll = new JScrollPane(packetTable);
                tableScroll.setBorder(titled("Captured Packets  —  click a row to inspect"));

                // The table header can be missed by some compositors; use an explicit
                // column-header strip so the columns are always labelled.
                packetTable.getTableHeader().setVisible(false);
                JPanel columnHeader = new JPanel(new GridLayout(1, 9, 0, 0));
                columnHeader.setBackground(new Color(65, 65, 75));
                columnHeader.setOpaque(true);
                columnHeader.setPreferredSize(new Dimension(0, 28));
                String[] headerLabels = {"#", "Time", "Proto", "Source IP", "Dest IP", "Size", "Geolocation", "Application", "Summary"};
                for (int i = 0; i < headerLabels.length; i++) {
                    JLabel label = new JLabel(headerLabels[i], SwingConstants.CENTER);
                    label.setOpaque(true);
                    label.setBackground(new Color(65, 65, 75));
                    label.setForeground(Color.WHITE);
                    label.setFont(new Font("SansSerif", Font.BOLD, 12));
                    label.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
                    columnHeader.add(label);
                }
                JPanel tableWrapper = new JPanel(new BorderLayout());
        tableWrapper.add(columnHeader, BorderLayout.NORTH);
        tableWrapper.add(tableScroll, BorderLayout.CENTER);

                JTextArea detailArea = new JTextArea();
                detailArea.setEditable(false);
        detailArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        detailArea.setBackground(new Color(28, 28, 32));
        detailArea.setForeground(new Color(160, 220, 160));
        detailArea.setMargin(new Insets(10, 12, 10, 12));
        detailArea.setText("  Click any row above to inspect the full packet details here.");

        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setBorder(titled("Packet Detail Inspector"));
        detailScroll.setPreferredSize(new Dimension(0, 210));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableWrapper, detailScroll);
        split.setResizeWeight(0.72);
        split.setDividerSize(6);
        return split;
    }

    //IP

    private JPanel buildIPTrackerTab() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.setBackground(Color.WHITE);

        JLabel desc = new JLabel(
            "<html><b>IP Source Tracker</b> — Every unique source IP seen, packet counts per protocol, " +
            "estimated geolocation, and likely application. Click column headers to sort. " +
            "Rows highlighted red = blocked by security engine.</html>"
        );
        desc.setFont(new Font("SansSerif", Font.PLAIN, 12));
        desc.setBorder(BorderFactory.createEmptyBorder(0, 4, 8, 4));
        panel.add(desc, BorderLayout.NORTH);

        ipTableModel = new IPTableModel();
        ipTable      = new JTable(ipTableModel);
        ipTable.setRowHeight(24);
        ipTable.setFont(new Font("Monospaced", Font.PLAIN, 12));
        styleHeader(ipTable);
        ipTable.setDefaultRenderer(Object.class, new IPRowRenderer());
        ipTable.setGridColor(new Color(200, 200, 200));
        ipTable.setShowGrid(true);
        ipTable.setAutoCreateRowSorter(true);

        String[] ipCols = {"Source IP","Total","TCP","UDP","ICMP","HTTP","Geolocation","Country","Last Seen","Application","Status"};
        int[]    ipW    = {140, 65, 55, 55, 55, 55, 160, 55, 120, 200, 90};
        for (int i = 0; i < ipW.length; i++)
            ipTable.getColumnModel().getColumn(i).setPreferredWidth(ipW[i]);

        JScrollPane scroll = new JScrollPane(ipTable);
        scroll.setBorder(titled("Source IP Address Table  —  click column headers to sort"));
        panel.add(scroll, BorderLayout.CENTER);

        //Legend as per followed
        JPanel legend = new JPanel(new FlowLayout(FlowLayout.LEFT, 14, 5));
        legend.setBackground(new Color(240, 240, 245));
        legend.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(190, 190, 200)));
        legend.add(chip(new Color(255, 190, 190), "Blocked IP"));
        legend.add(chip(new Color(255, 235, 175), "High traffic (50+ packets)"));
        legend.add(chip(new Color(215, 240, 215), "Normal"));
        panel.add(legend, BorderLayout.SOUTH);

        return panel;
    }

    //Cybersecurity
    private JPanel buildSecurityTab() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        JPanel summaryBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 6));
        summaryBar.setBackground(new Color(50, 50, 58));
        alertCountLabel   = new JLabel("Alerts: 0");
        blockedCountLabel = new JLabel("Blocked IPs: 0");
        for (JLabel l : new JLabel[]{alertCountLabel, blockedCountLabel}) {
            l.setForeground(Color.WHITE);
            l.setFont(new Font("SansSerif", Font.BOLD, 13));
            summaryBar.add(l);
        }
        JButton unblockSel = makeBtn(" Unblock Selected ", new Color(0, 110, 200), Color.WHITE, 12);
        JButton unblockAll = makeBtn(" Unblock All ",      new Color(100,100,110), Color.WHITE, 12);
        unblockSel.addActionListener(e -> onUnblockSelected());
        unblockAll.addActionListener(e -> onUnblockAll());
        summaryBar.add(unblockSel);
        summaryBar.add(unblockAll);
        panel.add(summaryBar, BorderLayout.NORTH);

        alertTableModel = new AlertTableModel();
        alertTable      = new JTable(alertTableModel);
        alertTable.setRowHeight(24);
        alertTable.setFont(new Font("Monospaced", Font.PLAIN, 12));
        styleHeader(alertTable);
        alertTable.setDefaultRenderer(Object.class, new ThreatColorRenderer());
        alertTable.setGridColor(new Color(200,200,200));
        alertTable.setShowGrid(true);

        int[] aw = {90,80,160,130,75,400};
        for (int i = 0; i < aw.length; i++)
            alertTable.getColumnModel().getColumn(i).setPreferredWidth(aw[i]);

        JScrollPane alertScroll = new JScrollPane(alertTable);
        alertScroll.setBorder(titled("Threat Alerts"));

        blockedIPModel = new DefaultListModel<>();
        blockedIPList  = new JList<>(blockedIPModel);
        blockedIPList.setFont(new Font("Monospaced", Font.PLAIN, 13));
        blockedIPList.setBackground(new Color(40, 20, 20));
        blockedIPList.setForeground(new Color(255, 100, 100));
        blockedIPList.setSelectionBackground(new Color(100, 30, 30));
        JScrollPane blockedScroll = new JScrollPane(blockedIPList);
        blockedScroll.setBorder(titled("Blocked IPs"));
        blockedScroll.setPreferredSize(new Dimension(190, 0));

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, alertScroll, blockedScroll);
        split.setResizeWeight(0.80);
        split.setDividerSize(5);
        panel.add(split, BorderLayout.CENTER);
        panel.add(buildThresholdPanel(), BorderLayout.SOUTH);
        return panel;
    }

    private JPanel buildThresholdPanel() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 5));
        p.setBackground(new Color(230, 230, 235));
        p.setBorder(BorderFactory.createTitledBorder("Detection Thresholds  (packets per time window)"));
        p.setFont(new Font("SansSerif", Font.PLAIN, 11));

        var td = engine.getThreatDetector();
        String[][] rows = {
            {"SYN Flood:", String.valueOf(td.getSynFloodThreshold())},
            {"UDP Flood:", String.valueOf(td.getUdpFloodThreshold())},
            {"ICMP Flood:", String.valueOf(td.getIcmpFloodThreshold())},
            {"HTTP Flood:", String.valueOf(td.getHttpFloodThreshold())},
            {"Port Scan:", String.valueOf(td.getPortScanThreshold())},
            {"Window (s):", String.valueOf(td.getTimeWindowSeconds())}
        };
        for (String[] r : rows) {
            JLabel lbl = new JLabel(r[0]);
            lbl.setFont(new Font("SansSerif", Font.BOLD, 11));
            JSpinner sp = new JSpinner(new SpinnerNumberModel(Integer.parseInt(r[1]), 1, 500, 1));
            sp.setPreferredSize(new Dimension(65, 26));
            String key = r[0];
            sp.addChangeListener(e -> {
                int v = (int) sp.getValue();
                switch (key) {
                    case "SYN Flood:"  -> td.setSynFloodThreshold(v);
                    case "UDP Flood:"  -> td.setUdpFloodThreshold(v);
                    case "ICMP Flood:" -> td.setIcmpFloodThreshold(v);
                    case "HTTP Flood:" -> td.setHttpFloodThreshold(v);
                    case "Port Scan:"  -> td.setPortScanThreshold(v);
                    case "Window (s):" -> td.setTimeWindowSeconds(v);
                }
            });
            p.add(lbl); p.add(sp);
        }
        return p;
    }

    //Status
    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(new Color(45, 45, 52));
        bar.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));

        statusLabel = new JLabel("  IDLE — press START to begin capturing packets");
        statusLabel.setForeground(new Color(180, 180, 190));
        statusLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        statsLabel = new JLabel("Packets: 0  |  TCP: 0   UDP: 0   ICMP: 0   HTTP: 0  |  Blocked: 0");
        statsLabel.setForeground(new Color(150, 210, 150));
        statsLabel.setFont(new Font("Monospaced", Font.PLAIN, 12));

        bar.add(statusLabel, BorderLayout.WEST);
        bar.add(statsLabel,  BorderLayout.EAST);
        return bar;
    }

   //Listen sect.═════════════════════════════════════════════════════════════

    private void registerEngineListener() {
        engine.addPacketListener(packet -> SwingUtilities.invokeLater(() -> {
            tableModel.addPacket(packet);
            ipTableModel.update(packet, engine.getThreatDetector().getBlockedIPs());
            int last = packetTable.getRowCount() - 1;
            if (last >= 0)
                packetTable.scrollRectToVisible(packetTable.getCellRect(last, 0, true));
            updateStats();
        }));
    }

    private void registerSecurityListener() {
        engine.getThreatDetector().addAlertListener(alert -> SwingUtilities.invokeLater(() -> {
            alertTableModel.addAlert(alert);
            int last = alertTable.getRowCount() - 1;
            if (last >= 0)
                alertTable.scrollRectToVisible(alertTable.getCellRect(last, 0, true));
            refreshBlockedIPs();
            // Re-render IP tracker to show newly blocked rows
            ipTableModel.fireTableDataChanged();
            updateStats();
            if (alert.getLevel() == ThreatLevel.HIGH || alert.getLevel() == ThreatLevel.CRITICAL)
                tabbedPane.setTitleAt(2, "  Security (" + engine.getThreatDetector().getAlertCount() + ")  ");
        }));
    }


    //Buttons
    private void onStart() {
        engine.setCaptureRate((int) rateSpinner.getValue());
        engine.start();
        startBtn.setEnabled(false);
        pauseBtn.setEnabled(true);
        stopBtn.setEnabled(true);
        setStatus("  CAPTURING — packets are being recorded", new Color(50, 200, 50));
    }

    private void onPause() {
        if (engine.getState() == CaptureEngine.CaptureState.RUNNING) {
            engine.pause();
            pauseBtn.setText("  RESUME  ");
            pauseBtn.setBackground(new Color(0, 110, 160));
            setStatus("  PAUSED — click RESUME to continue", new Color(220, 180, 50));
        } else {
            engine.resume();
            pauseBtn.setText("  PAUSE  ");
            pauseBtn.setBackground(new Color(160, 100, 0));
            setStatus("  CAPTURING — packets are being recorded", new Color(50, 200, 50));
        }
    }

    private void onStop() {
        engine.stop();
        startBtn.setEnabled(true);
        pauseBtn.setEnabled(false);
        pauseBtn.setText("  PAUSE  ");
        pauseBtn.setBackground(new Color(160, 100, 0));
        stopBtn.setEnabled(false);
        setStatus("  STOPPED — press START to begin a new session", new Color(180, 180, 190));
    }

    private void onClear() {
        engine.clear();
        tableModel.clear();
        alertTableModel.clear();
        ipTableModel.clear();
        blockedIPModel.clear();
        detailArea.setText("  Click any row above to inspect the full packet details here.");
        tabbedPane.setTitleAt(2, "  Security  ");
        updateStats();
        setStatus("  IDLE — press START to begin capturing packets", new Color(180, 180, 190));
        startBtn.setEnabled(true);
        pauseBtn.setEnabled(false);
        stopBtn.setEnabled(false);
    }

    private void onApplyFilter() {
        List<Filterable> filters = new ArrayList<>();
        String proto = (String) protocolFilter.getSelectedItem();
        if (proto != null && !proto.equals("All Protocols"))
            filters.add(FilterFactory.byProtocol(proto));
        String ip = ipFilter.getText().trim();
        if (!ip.isEmpty()) filters.add(FilterFactory.byIP(ip));
        String pt = portFilter.getText().trim();
        if (!pt.isEmpty()) {
            try { filters.add(FilterFactory.byPort(Integer.parseInt(pt))); }
            catch (NumberFormatException ex) {
                JOptionPane.showMessageDialog(this, "Port must be a number.", "Invalid", JOptionPane.WARNING_MESSAGE);
                return;
            }
        }
        if (filters.isEmpty())        engine.clearFilter();
        else if (filters.size() == 1) engine.setFilter(filters.get(0));
        else                          engine.setFilter(FilterFactory.combined(filters));
        tableModel.clear();
        engine.getFilteredPackets().forEach(tableModel::addPacket);
    }

    private void onClearFilter() {
        protocolFilter.setSelectedIndex(0);
        ipFilter.setText(""); portFilter.setText("");
        engine.clearFilter();
        tableModel.clear();
        engine.getFilteredPackets().forEach(tableModel::addPacket);
    }

    private void onPacketSelected() {
        int row = packetTable.getSelectedRow();
        if (row >= 0 && row < tableModel.getPacketCount())
            detailArea.setText(tableModel.getPacketAt(row).getDetailInfo());
    }

    private void onUnblockSelected() {
        String sel = blockedIPList.getSelectedValue();
        if (sel != null) { engine.getThreatDetector().unblockIP(sel); refreshBlockedIPs(); updateStats(); ipTableModel.fireTableDataChanged(); }
    }

    private void onUnblockAll() {
        engine.getThreatDetector().unblockAll(); refreshBlockedIPs(); updateStats(); ipTableModel.fireTableDataChanged();
    }

    //Helpers
    private void refreshBlockedIPs() {
        blockedIPModel.clear();
        engine.getThreatDetector().getBlockedIPs().forEach(blockedIPModel::addElement);
        blockedCountLabel.setText("Blocked IPs: " + engine.getThreatDetector().getBlockedCount());
        alertCountLabel.setText("Alerts: " + engine.getThreatDetector().getAlertCount());
    }

    private void updateStats() {
        statsLabel.setText(String.format(
            "Packets: %d  |  TCP: %d   UDP: %d   ICMP: %d   HTTP: %d  |  Blocked: %d",
            engine.getTotalCaptured(), engine.getTcpCount(), engine.getUdpCount(),
            engine.getIcmpCount(), engine.getHttpCount(), engine.getTotalBlocked()));
    }

    private void setStatus(String text, Color color) {
        statusLabel.setText(text);
        statusLabel.setForeground(color);
    }

    //Toolbar
    private JButton makeBtn(String text, Color bg, Color fg, int fontSize) {
        JButton b = new JButton(text);
        b.setBackground(bg);
        b.setForeground(fg);
        b.setFont(new Font("SansSerif", Font.BOLD, fontSize));
        b.setFocusPainted(false);
        b.setOpaque(true);
        b.setBorderPainted(true);
        b.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(bg.darker(), 1),
            BorderFactory.createEmptyBorder(7, 14, 7, 14)
        ));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        // Hover effect
        b.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseEntered(java.awt.event.MouseEvent e) { b.setBackground(bg.brighter()); }
            public void mouseExited(java.awt.event.MouseEvent e)  { b.setBackground(bg); }
        });
        return b;
    }

    private JLabel fieldLabel(String text) {
        JLabel l = new JLabel(text);
        l.setFont(new Font("SansSerif", Font.BOLD, 12));
        l.setForeground(new Color(40, 40, 60));
        return l;
    }

    private JPanel chip(Color bg, String label) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        p.setOpaque(false);
        JLabel box = new JLabel("  ");
        box.setOpaque(true);
        box.setBackground(bg);
        box.setBorder(BorderFactory.createLineBorder(bg.darker(), 1));
        box.setPreferredSize(new Dimension(18, 14));
        JLabel txt = new JLabel(label);
        txt.setFont(new Font("SansSerif", Font.PLAIN, 11));
        txt.setForeground(new Color(40, 40, 50));
        p.add(box); p.add(txt);
        return p;
    }

    private void styleHeader(JTable t) {
            JTableHeader h = t.getTableHeader();
            h.setOpaque(true);
            h.setVisible(true);
            h.setBackground(new Color(65, 65, 75));
            h.setForeground(Color.WHITE);
            h.setFont(new Font("SansSerif", Font.BOLD, 12));
            h.setReorderingAllowed(false);
            h.setPreferredSize(new Dimension(0, 28));
            h.repaint();
        }

    private Border titled(String title) {
        return BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(new Color(180, 180, 195), 1), title,
            TitledBorder.LEFT, TitledBorder.TOP,
            new Font("SansSerif", Font.BOLD, 11), new Color(50, 50, 120));
    }

    static String geoLookup(String ip) {
        for (Map.Entry<String, String[]> e : GEO_DB.entrySet())
            if (ip.startsWith(e.getKey())) return e.getValue()[0];
        return "Unknown";
    }

    static String countryCode(String ip) {
        for (Map.Entry<String, String[]> e : GEO_DB.entrySet())
            if (ip.startsWith(e.getKey())) return e.getValue()[1];
        return "??";
    }

    static String appLookup(Packet p) {
        if (p instanceof TCPPacket tcp) {
            String a = APP_MAP.get(tcp.getDestinationPort());
            if (a == null) a = APP_MAP.get(tcp.getSourcePort());
            if (p instanceof HTTPPacket) return "HTTP / Web Browser";
            return a != null ? a : "Unknown App (TCP:" + tcp.getDestinationPort() + ")";
        }
        if (p instanceof UDPPacket udp) {
            String a = APP_MAP.get(udp.getDestinationPort());
            if (a == null) a = APP_MAP.get(udp.getSourcePort());
            return a != null ? a : "Unknown App (UDP:" + udp.getDestinationPort() + ")";
        }
        if (p instanceof ICMPPacket) return "Ping / Network Diagnostic";
        return "Unknown";
    }


    //Models
    private static class PacketTableModel extends DefaultTableModel {
        private final List<Packet> packets = new ArrayList<>();
        private static final String[] COLS = {
            "#","Time","Proto","Source IP","Dest IP","Size","Geolocation","Application","Summary"
        };
        public PacketTableModel() { super(COLS, 0); }

        public void addPacket(Packet p) {
            packets.add(p);
            addRow(new Object[]{
                p.getId(), p.getFormattedTime(), p.getProtocol(),
                p.getSourceIP(), p.getDestinationIP(), p.getPacketSize(),
                geoLookup(p.getSourceIP()),
                appLookup(p),
                p.getSummary()
            });
        }
        public void clear()                    { packets.clear(); setRowCount(0); }
        public Packet getPacketAt(int row)     { return packets.get(row); }
        public int getPacketCount()            { return packets.size(); }
        public boolean isCellEditable(int r, int c) { return false; }
    }

    private static class IPTableModel extends DefaultTableModel {
        private static final String[] COLS = {
            "Source IP","Total","TCP","UDP","ICMP","HTTP",
            "Geolocation","Country","Last Seen","Application","Status"
        };
        //ip -> [total, tcp, udp, icmp, http, lastSeen, lastApp]
        private final LinkedHashMap<String, Object[]> data = new LinkedHashMap<>();

        public IPTableModel() { super(COLS, 0); }

        public void update(Packet p, Set<String> blocked) {
            String ip  = p.getSourceIP();
            String app = appLookup(p);
            Object[] row = data.computeIfAbsent(ip, k -> new Object[]{0,0,0,0,0,"",""});
            row[0] = (int)row[0] + 1;
            switch (p.getProtocol()) {
                case "TCP","HTTP" -> row[1] = (int)row[1] + 1;
                case "UDP"        -> row[2] = (int)row[2] + 1;
                case "ICMP"       -> row[3] = (int)row[3] + 1;
            }
            if (p.getProtocol().equals("HTTP")) row[4] = (int)row[4] + 1;
            row[5] = p.getFormattedTime();
            row[6] = app;
            rebuildRows(blocked);
        }

        private void rebuildRows(Set<String> blocked) {
            setRowCount(0);
            for (Map.Entry<String, Object[]> e : data.entrySet()) {
                String ip = e.getKey(); Object[] d = e.getValue();
                addRow(new Object[]{
                    ip, d[0], d[1], d[2], d[3], d[4],
                    geoLookup(ip), countryCode(ip), d[5], d[6],
                    blocked.contains(ip) ? "BLOCKED" : "OK"
                });
            }
        }

        public void clear() { data.clear(); setRowCount(0); }
        public boolean isCellEditable(int r, int c) { return false; }
    }

    private static class AlertTableModel extends DefaultTableModel {
        private final List<ThreatAlert> alerts = new ArrayList<>();
        private static final String[] COLS = {"Time","Level","Attack Type","Source IP","Blocked?","Details"};
        public AlertTableModel() { super(COLS, 0); }

        public void addAlert(ThreatAlert a) {
            alerts.add(a);
            addRow(new Object[]{
                a.getFormattedTime(), a.getLevel().getLabel(),
                a.getAttackType().getName(), a.getSourceIP(),
                a.isBlocked() ? "YES" : "--", a.getDetails()
            });
        }
        public void clear()                         { alerts.clear(); setRowCount(0); }
        public ThreatAlert getAlertAt(int row)      { return alerts.get(row); }
        public boolean isCellEditable(int r, int c) { return false; }
    }

    //Renderers

    private class ProtocolColorRenderer extends DefaultTableCellRenderer {
        public Component getTableCellRendererComponent(JTable t, Object v,
                boolean sel, boolean foc, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            if (!sel && row < tableModel.getPacketCount()) {
                c.setBackground(switch (tableModel.getPacketAt(row).getProtocol()) {
                    case "TCP"  -> C_TCP;
                    case "UDP"  -> C_UDP;
                    case "ICMP" -> C_ICMP;
                    case "HTTP" -> C_HTTP;
                    default     -> C_OTHER;
                });
                c.setForeground(Color.BLACK);
            }
            return c;
        }
    }

    private class IPRowRenderer extends DefaultTableCellRenderer {
        public Component getTableCellRendererComponent(JTable t, Object v,
                boolean sel, boolean foc, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            if (!sel) {
                int modelRow = t.convertRowIndexToModel(row);
                Object status = ipTableModel.getValueAt(modelRow, 10);
                Object total  = ipTableModel.getValueAt(modelRow, 1);
                if ("BLOCKED".equals(status)) {
                    c.setBackground(new Color(255, 190, 190));
                    c.setForeground(new Color(140, 0, 0));
                } else if (total instanceof Integer i && i >= 50) {
                    c.setBackground(new Color(255, 235, 175));
                    c.setForeground(Color.BLACK);
                } else {
                    c.setBackground(new Color(215, 240, 215));
                    c.setForeground(Color.BLACK);
                }
            }
            return c;
        }
    }

    private class ThreatColorRenderer extends DefaultTableCellRenderer {
        public Component getTableCellRendererComponent(JTable t, Object v,
                boolean sel, boolean foc, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            if (!sel && row < alertTableModel.getRowCount()) {
                ThreatAlert a = alertTableModel.getAlertAt(row);
                c.setBackground(a.getLevel().getColor());
                c.setForeground(a.getLevel() == ThreatLevel.CRITICAL ? Color.WHITE : Color.BLACK);
            }
            return c;
        }
    }
}
