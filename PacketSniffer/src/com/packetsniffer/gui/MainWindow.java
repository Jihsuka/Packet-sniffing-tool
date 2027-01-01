package com.packetsniffer.gui;

import com.packetsniffer.capture.CaptureEngine;
import com.packetsniffer.capture.PcapReader;
import com.packetsniffer.filter.FilterFactory;
import com.packetsniffer.filter.Filterable;
import com.packetsniffer.model.*;
import com.packetsniffer.security.ThreatAlert;
import com.packetsniffer.security.DetectorSettings;
import com.packetsniffer.security.ThreatLevel;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.util.*;
import java.time.format.DateTimeFormatter;
import java.time.LocalDateTime;

public class MainWindow extends JFrame {

    private final CaptureEngine engine = new CaptureEngine();

    private final DetectorSettings detectorSettings = DetectorSettings.loadOrDefault();

    private File currentCaptureFile;
    private int currentSkipped;
    private java.util.List<String> currentSkippedReasons = new ArrayList<>();
    private AttributionMatcher attributionMatcher = AttributionMatcher.empty();

    //Packets
    private JTable packetTable;
    private PacketTableModel tableModel;
    private JTextArea detailArea;

    //IP Addresses
    private JTable ipTable;
    private IPTableModel ipTableModel;
    private JTable sourceTable;
    private SourceTableModel sourceTableModel;
    private SourceVisualPanel sourceVisual;
    private JButton filterFlowButton;

    //Cybersecurity
    private JTable alertTable;
    private AlertTableModel alertTableModel;
    private JList<String> blockedIPList;
    private DefaultListModel<String> blockedIPModel;
    private JLabel alertCountLabel, blockedCountLabel, allowedCountLabel;

    //Control
    private JTabbedPane tabbedPane;
    private JButton startBtn, pauseBtn, stopBtn, clearBtn;
    private JButton prevPage, nextPage;
    private JLabel pageLabel, statusLabel, statsLabel;
    private JComboBox<String> protocolFilter;
    private JTextField ipFilter, portFilter;
    private JSpinner rateSpinner;
    private int currentPage = 0;
    private static final int PAGE_SIZE = 500;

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
        detectorSettings.applyTo(engine.getThreatDetector());
        buildUI();
                setJMenuBar(buildMenuBar());
                registerEngineListener();
                registerSecurityListener();
                engine.addStateListener(state -> SwingUtilities.invokeLater(() -> {
                    updateCaptureButtons();
                    if (state == CaptureEngine.CaptureState.RUNNING) {
                        setStatus(engine.isReplayMode()
                            ? "  REPLAYING — playback is running"
                            : "  CAPTURING — packets are being recorded",
                            new Color(50, 200, 50));
                    } else if (state == CaptureEngine.CaptureState.PAUSED) {
                        setStatus("  PAUSED — click RESUME to continue", new Color(220, 180, 50));
                    } else {
                        setStatus(engine.isReplayMode()
                            ? "  REPLAY IDLE — press PLAY REPLAY"
                            : "  IDLE — press START to begin capturing packets",
                            new Color(180, 180, 190));
                    }
                }));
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
                prevPage = makeBtn(" ◀ ", new Color(100, 100, 110), Color.WHITE, 12);
                nextPage = makeBtn(" ▶ ", new Color(100, 100, 110), Color.WHITE, 12);
                pageLabel = new JLabel("Page 1/1");
                applyBtn.addActionListener(e -> onApplyFilter());
                resetBtn.addActionListener(e -> onClearFilter());
                prevPage.addActionListener(e -> showPage(currentPage - 1));
                nextPage.addActionListener(e -> showPage(currentPage + 1));
                row.add(applyBtn);
                row.add(resetBtn);
                row.add(Box.createHorizontalStrut(8));
                row.add(prevPage);
                row.add(pageLabel);
                row.add(nextPage);

        return row;
    }

    //Main
    private JTabbedPane buildTabs() {
        tabbedPane = new JTabbedPane(JTabbedPane.TOP);
        tabbedPane.setFont(new Font("SansSerif", Font.BOLD, 13));
        tabbedPane.addTab("  Packets  ",    buildPacketTab());
        tabbedPane.addTab("  IP Tracker  ", buildIPTrackerTab());
        tabbedPane.addTab("  Security  ",   buildSecurityTab());
        tabbedPane.addTab("  Sources  ",    buildSourcesTab());
        tabbedPane.addChangeListener(e -> {
            if (tabbedPane.getSelectedIndex() == 3) refreshSources();
        });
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

        int[] widths = {45, 90, 65, 125, 125, 60, 130, 190, 260, 150, 300};
        for (int i = 0; i < widths.length; i++)
            packetTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        packetTable.getColumnModel().getColumn(0).setMaxWidth(55);
        packetTable.getColumnModel().getColumn(2).setMaxWidth(70);
        packetTable.getColumnModel().getColumn(5).setMaxWidth(70);

        packetTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) onPacketSelected();
        });

        JScrollPane tableScroll = new JScrollPane(packetTable);
                tableScroll.setBorder(titled("Captured Packets — app inferred from ports/DNS/HTTP; pcap replay has no process/PID"));

                // The table header can be missed by some compositors; use an explicit
                // column-header strip so the columns are always labelled.
                packetTable.getTableHeader().setVisible(false);
                JPanel columnHeader = new JPanel(new GridLayout(1, 11, 0, 0));
                columnHeader.setBackground(new Color(65, 65, 75));
                columnHeader.setOpaque(true);
                columnHeader.setPreferredSize(new Dimension(0, 28));
                String[] headerLabels = {"#", "Time", "Proto", "Source IP", "Dest IP", "Size", "Geolocation", "Remote App", "Process / Owning App", "Packet Type", "Summary"};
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
                                this.detailArea = detailArea;

        JScrollPane detailScroll = new JScrollPane(detailArea);
        detailScroll.setBorder(titled("Packet Detail Inspector"));
        detailScroll.setPreferredSize(new Dimension(0, 210));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableWrapper, detailScroll);
        split.setResizeWeight(0.72);
        split.setDividerSize(6);
        return split;
    }

    //IP

    private JPanel buildSourcesTab() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.setBackground(Color.WHITE);

        JLabel desc = new JLabel(
            "<html><b>Observed flows</b> — grouped by source IP, destination IP, and protocol. " +
            "The source view uses all captured packets, independent of the packet filter. " +
            "Click a flow, then choose <b>Filter packets to selected flow</b>. " +
            "Grouping is descriptive; it does not prove intent or process ownership.</html>");
        desc.setFont(new Font("SansSerif", Font.PLAIN, 12));
        desc.setBorder(BorderFactory.createEmptyBorder(0, 4, 8, 4));
        panel.add(desc, BorderLayout.NORTH);

        sourceTableModel = new SourceTableModel();
        sourceTable = new JTable(sourceTableModel);
        sourceTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        sourceTable.setRowHeight(24);
        sourceTable.setFont(new Font("Monospaced", Font.PLAIN, 12));
        sourceTable.setAutoCreateRowSorter(true);
        sourceTable.getTableHeader().setReorderingAllowed(false);
        styleHeader(sourceTable);
        sourceTable.setGridColor(new Color(200, 200, 200));
        sourceTable.setShowGrid(true);

        String[] sourceCols = {"Source IP", "Destination IP", "Proto", "Packets",
            "Source ports", "Destination ports", "First", "Last", "Bytes"};
        int[] sourceW = {145, 145, 70, 80, 145, 165, 105, 105, 110};
        for (int i = 0; i < sourceW.length; i++)
            sourceTable.getColumnModel().getColumn(i).setPreferredWidth(sourceW[i]);

        sourceVisual = new SourceVisualPanel();
        sourceVisual.setBorder(titled("Observed flow volume — top 6"));

        JScrollPane tableScroll = new JScrollPane(sourceTable);
        tableScroll.setBorder(titled("Flow table"));

        JButton filterFlow = new JButton(" Filter packets to selected flow ");
        filterFlowButton = filterFlow;
        filterFlow.addActionListener(e -> onFilterSelectedFlow());
        JPanel controls = new JPanel(new BorderLayout(8, 0));
        controls.setOpaque(false);
        controls.add(filterFlow, BorderLayout.WEST);
        JLabel hint = new JLabel("<html><small>Top flows are sorted by packet count. Port ranges are min–max.</small></html>");
        controls.add(hint, BorderLayout.EAST);

        JPanel center = new JPanel(new BorderLayout(0, 6));
        center.add(sourceVisual, BorderLayout.NORTH);
        center.add(tableScroll, BorderLayout.CENTER);
        panel.add(center, BorderLayout.CENTER);
        panel.add(controls, BorderLayout.SOUTH);
        return panel;
    }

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
                allowedCountLabel = new JLabel("Allowed IPs: 0");
                for (JLabel l : new JLabel[]{alertCountLabel, blockedCountLabel, allowedCountLabel}) {
                    l.setForeground(Color.WHITE);
                    l.setFont(new Font("SansSerif", Font.BOLD, 13));
                    summaryBar.add(l);
                }
                JButton unblockSel = makeBtn(" Unblock Selected ", new Color(0, 110, 200), Color.WHITE, 12);
                JButton unblockAll = makeBtn(" Unblock All ",      new Color(100,100,110), Color.WHITE, 12);
                JButton blockSel   = makeBtn(" Block Selected ",    new Color(170, 0, 0), Color.WHITE, 12);
                JButton allowSel   = makeBtn(" Allow Selected ",    new Color(0, 110, 70), Color.WHITE, 12);
                unblockSel.addActionListener(e -> onUnblockSelected());
                unblockAll.addActionListener(e -> onUnblockAll());
                blockSel.addActionListener(e -> onBlockSelected());
                allowSel.addActionListener(e -> onAllowSelected());
                summaryBar.add(unblockSel);
                summaryBar.add(unblockAll);
                summaryBar.add(blockSel);
                summaryBar.add(allowSel);
                panel.add(summaryBar, BorderLayout.NORTH);

        alertTableModel = new AlertTableModel();
        alertTable      = new JTable(alertTableModel);
        alertTable.setRowHeight(24);
        alertTable.setFont(new Font("Monospaced", Font.PLAIN, 12));
        styleHeader(alertTable);
        alertTable.setDefaultRenderer(Object.class, new ThreatColorRenderer());
        alertTable.setGridColor(new Color(200,200,200));
        alertTable.setShowGrid(true);

        int[] aw = {80, 80, 150, 130, 140, 60, 70, 70, 500};
        for (int i = 0; i < aw.length; i++)
            alertTable.getColumnModel().getColumn(i).setPreferredWidth(aw[i]);

        alertTable.getTableHeader().setVisible(false);
        JPanel alertHeader = new JPanel(new GridLayout(1, 9, 0, 0));
        alertHeader.setBackground(new Color(65, 65, 75));
        alertHeader.setOpaque(true);
        alertHeader.setPreferredSize(new Dimension(0, 28));
        String[] alertLabels = {"Time", "Level", "Attack Type", "Source IP", "Destination", "Count", "Window", "Blocked?", "Evidence"};
        for (int i = 0; i < alertLabels.length; i++) {
            JLabel label = new JLabel(alertLabels[i], SwingConstants.CENTER);
            label.setOpaque(true);
            label.setBackground(new Color(65, 65, 75));
            label.setForeground(Color.WHITE);
            label.setFont(new Font("SansSerif", Font.BOLD, 12));
            label.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
            alertHeader.add(label);
        }
        JScrollPane alertScroll = new JScrollPane(alertTable);
        alertScroll.setBorder(titled("Threat Alerts"));
        JPanel alertWrapper = new JPanel(new BorderLayout());
        alertWrapper.add(alertHeader, BorderLayout.NORTH);
        alertWrapper.add(alertScroll, BorderLayout.CENTER);

        blockedIPModel = new DefaultListModel<>();
        blockedIPList  = new JList<>(blockedIPModel);
        blockedIPList.setFont(new Font("Monospaced", Font.PLAIN, 13));
        blockedIPList.setBackground(new Color(40, 20, 20));
        blockedIPList.setForeground(new Color(255, 100, 100));
        blockedIPList.setSelectionBackground(new Color(100, 30, 30));
        JScrollPane blockedScroll = new JScrollPane(blockedIPList);
        blockedScroll.setBorder(titled("Blocked IPs"));
        blockedScroll.setPreferredSize(new Dimension(190, 0));

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, alertWrapper, blockedScroll);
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
        detectorSettings.applyTo(td);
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
                detectorSettings.copyFrom(td);
                try {
                    detectorSettings.saveDefault();
                } catch (IOException saveError) {
                    System.err.println("Could not save detector thresholds: " + saveError.getMessage());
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

   //Menu / file actions
    private JMenuBar buildMenuBar() {
        JMenuBar bar = new JMenuBar();
        JMenu file = new JMenu("File");
        file.setMnemonic(KeyEvent.VK_F);

        JMenuItem open = new JMenuItem("Open Capture...");
        open.setAccelerator(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_O, java.awt.event.InputEvent.CTRL_DOWN_MASK));
        open.addActionListener(e -> chooseCaptureFile());

        JMenuItem sample = new JMenuItem("Load Sample...");
        sample.setAccelerator(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_S, java.awt.event.InputEvent.CTRL_DOWN_MASK));
        sample.addActionListener(e -> loadSelectedSample());

        JMenuItem guided = new JMenuItem("Guided Demo...");
        guided.addActionListener(e -> showGuidedDemo());

        JMenuItem exportPacketsCsv = new JMenuItem("Export Packets CSV...");
        exportPacketsCsv.addActionListener(e -> exportPackets(false));
        JMenuItem exportPacketsJson = new JMenuItem("Export Packets JSON...");
        exportPacketsJson.addActionListener(e -> exportPackets(true));
        JMenuItem exportAlertsCsv = new JMenuItem("Export Alerts CSV...");
        exportAlertsCsv.addActionListener(e -> exportAlerts(false));
        JMenuItem exportAlertsJson = new JMenuItem("Export Alerts JSON...");
                exportAlertsJson.addActionListener(e -> exportAlerts(true));
                JMenuItem exportCase = new JMenuItem("Export Case Bundle ZIP...");
                exportCase.addActionListener(e -> exportCaseBundle());

                file.add(open);
        file.add(sample);
        JMenuItem loadAttribution = new JMenuItem("Load Attribution Events...");
        loadAttribution.addActionListener(e -> chooseAttributionFile());
        file.add(loadAttribution);
        file.addSeparator();
        file.add(exportPacketsCsv);
        file.add(exportPacketsJson);
        file.addSeparator();
        file.add(exportAlertsCsv);
                file.add(exportAlertsJson);
                file.add(exportCase);
                file.addSeparator();
        JMenuItem exit = new JMenuItem("Exit");
        exit.addActionListener(e -> System.exit(0));
        file.add(exit);

        bar.add(file);
        return bar;
    }

    private void chooseCaptureFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Open packet capture");
        chooser.setFileFilter(new FileNameExtensionFilter("Packet captures (pcap/pcapng)", "pcap", "pcapng"));
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            loadCaptureFile(chooser.getSelectedFile());
        }
    }

    private void chooseAttributionFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Load process attribution events");
        chooser.setFileFilter(new FileNameExtensionFilter("Attribution logs (TSV)", "tsv", "txt"));
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            loadAttributionFile(chooser.getSelectedFile());
        }
    }

    private void loadAttributionFile(File file) {
        try {
            java.util.List<ProcessAttributionEvent> events = AttributionParser.parse(file.toPath());
            attributionMatcher = new AttributionMatcher(events);
            tableModel.setMatcher(attributionMatcher);
            if (engine.getTotalCaptured() > 0) showPage(currentPage);
            setStatus("  Loaded " + events.size() + " attribution events" +
                (engine.getTotalCaptured() == 0 ? " — load/play a capture to see process names" : ""),
                new Color(80, 160, 220));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not read attribution log:\n" + ex.getMessage(),
                "Attribution load failed", JOptionPane.ERROR_MESSAGE);
            setStatus("  Could not load attribution events", new Color(220, 80, 80));
        }
    }

    private void loadSelectedSample() {
        String[] names = {"Normal traffic", "SYN flood", "Port scan", "Web + DNS", "UDP flood",
                    "IPv6 traffic", "Local/loopback", "DHCP/mDNS", "SSH/admin", "UDP video",
                    "HTTP keep-alive"};
                String[] files = {"normal.pcap", "syn-flood.pcap", "port-scan.pcap", "web-dns.pcap",
                    "udp-flood.pcap", "ipv6.pcap", "local-traffic.pcap", "dhcp-mdns.pcap",
                    "ssh-admin.pcap", "udp-video.pcap", "http-keepalive.pcap"};
        Object choice = JOptionPane.showInputDialog(this,
            "Choose a sample capture:", "Load sample", JOptionPane.QUESTION_MESSAGE,
            null, names, names[0]);
        if (choice == null) return;
        int index = java.util.Arrays.asList(names).indexOf(choice);
        File file = new File("samples", files[index]);
        if (!file.isFile()) {
            JOptionPane.showMessageDialog(this,
                "Sample not found: " + file.getAbsolutePath()
                + "\n\nKeep the samples folder next to the working directory, or use Open Capture.",
                "Sample missing", JOptionPane.ERROR_MESSAGE);
            return;
        }
        loadCaptureFile(file);
    }

    private void showGuidedDemo() {
        JDialog dialog = new JDialog(this, "Guided Demo", false);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        JPanel panel = new JPanel(new BorderLayout(0, 12));
        panel.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        JTextArea instructions = new JTextArea(
            "This replay-only demo loads a bundled sample, starts playback, and points you at the evidence.\n"
            + "\n"
            + "1. Choose a scenario below.\n"
            + "2. Wait for the replay to finish (20 pkt/s).\n"
            + "3. Attack scenarios open on Security; normal traffic opens on Packets.\n"
            + "4. Read the alert evidence or click a row, then export a case bundle.\n"
            + "5. The attribution example loads http-keepalive plus a synthetic paired log.\n"
            + "\n"
            + "This is not live capture, TLS decryption, or an IDS. The samples are synthetic.\n"
            + "The Windows sampler is TCP-only; it is not ETW/EDR or a packet capture.");
        instructions.setEditable(false);
        instructions.setLineWrap(true);
        instructions.setWrapStyleWord(true);
        instructions.setFont(new Font("SansSerif", Font.PLAIN, 14));
        instructions.setMargin(new Insets(0, 0, 0, 0));

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton syn = new JButton("SYN flood");
        JButton scan = new JButton("Port scan");
        JButton normal = new JButton("Normal traffic");
        JButton attribution = new JButton("Attribution example");
        JButton close = new JButton("Close");

        java.util.function.BiConsumer<String, Boolean> loadAndPlay = (capture, security) -> {
            dialog.dispose();
            loadCaptureFile(new File("samples", capture));
            rateSpinner.setValue(20);
            engine.setCaptureRate(20);
            onStart();
            tabbedPane.setSelectedIndex(security ? 2 : 0);
            setStatus("  Guided demo: " + capture + " — wait for replay to finish",
                new Color(80, 160, 220));
            new javax.swing.Timer(2500, ev -> {
                if (!packetTable.isShowing()) return;
                int row = packetTable.getRowCount() - 1;
                if (row >= 0) {
                    packetTable.setRowSelectionInterval(row, row);
                    onPacketSelected();
                }
            }).start();
        };

        syn.addActionListener(e -> loadAndPlay.accept("syn-flood.pcap", true));
        scan.addActionListener(e -> loadAndPlay.accept("port-scan.pcap", true));
        normal.addActionListener(e -> loadAndPlay.accept("normal.pcap", false));
        attribution.addActionListener(e -> {
            dialog.dispose();
            loadCaptureFile(new File("samples/http-keepalive.pcap"));
            loadAttributionFile(new File("samples/http-keepalive-attribution.tsv"));
            rateSpinner.setValue(20);
            engine.setCaptureRate(20);
            onStart();
            tabbedPane.setSelectedIndex(0);
            setStatus("  Guided demo: attribution example — click a row or wait for the first row",
                new Color(80, 160, 220));
            new javax.swing.Timer(3000, ev -> {
                if (!packetTable.isShowing()) return;
                if (packetTable.getRowCount() > 0) {
                    packetTable.setRowSelectionInterval(0, 0);
                    onPacketSelected();
                }
            }).start();
        });
        close.addActionListener(e -> dialog.dispose());

        buttons.add(syn);
        buttons.add(scan);
        buttons.add(normal);
        buttons.add(attribution);
        buttons.add(close);
        panel.add(instructions, BorderLayout.CENTER);
        panel.add(buttons, BorderLayout.SOUTH);
        dialog.setContentPane(panel);
        dialog.pack();
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }

    private void loadCaptureFile(File file) {
            try {
                setStatus("  Loading " + file.getName() + " ...", new Color(80, 160, 220));
                PcapReader.CaptureReadResult result = PcapReader.readDetailed(file.toPath());
                                currentCaptureFile = file;
                                currentSkipped = result.skipped();
                                currentSkippedReasons = new ArrayList<>(result.skippedReasons());
                                java.util.List<Packet> packets = result.packets();
                                if (packets.isEmpty()) {
                    JOptionPane.showMessageDialog(this, "No IPv4/Ethernet packets were found in that file.",
                        "Empty capture", JOptionPane.WARNING_MESSAGE);
                    return;
                }
                engine.loadCapture(packets);
                refreshSources();
                tableModel.clear();
                alertTableModel.clear();
                ipTableModel.clear();
                blockedIPModel.clear();
                detailArea.setText("  Click any row above to inspect the full packet details here.");
                                updateStats();
                                refreshBlockedIPs();
                                startBtn.setText("  PLAY REPLAY  ");
                                String skippedNote = result.skipped() == 0
                                    ? ""
                                    : " (" + result.skipped() + " skipped: " + String.join("; ", result.skippedReasons()) + ")";
                                detailArea.setText("  Click any row above to inspect the full packet details here." + skippedNote);
                                setStatus("  Loaded " + packets.size() + " packets" + skippedNote + " — press PLAY REPLAY",
                                    new Color(80, 160, 220));
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Could not read capture:\n" + ex.getMessage(),
                    "Load failed", JOptionPane.ERROR_MESSAGE);
                setStatus("  Could not load capture", new Color(220, 80, 80));
            }
        }

    private void exportPackets(boolean json) {
        if (engine.getTotalCaptured() == 0) {
            JOptionPane.showMessageDialog(this, "There are no packets to export yet.", "Nothing to export",
                JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export packets");
        chooser.setFileFilter(new FileNameExtensionFilter(json ? "JSON" : "CSV", json ? "json" : "csv"));
        chooser.setSelectedFile(new File("packets-export." + (json ? "json" : "csv")));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File file = chooser.getSelectedFile();
        if (!json && !file.getName().toLowerCase().endsWith(".csv")) file = new File(file.getPath() + ".csv");
        if (json && !file.getName().toLowerCase().endsWith(".json")) file = new File(file.getPath() + ".json");
        try {
            if (json) ExportUtil.exportPacketsJson(engine.getCapturedPackets(), file);
            else ExportUtil.exportPacketsCsv(engine.getCapturedPackets(), file);
            setStatus("  Exported " + engine.getTotalCaptured() + " packets to " + file.getName(), new Color(50, 180, 90));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Export failed:\n" + ex.getMessage(), "Export failed",
                JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportAlerts(boolean json) {
        var alerts = engine.getThreatDetector().getAlertHistory();
        if (alerts.isEmpty()) {
            JOptionPane.showMessageDialog(this, "There are no alerts to export yet.", "Nothing to export",
                JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export alerts");
        chooser.setFileFilter(new FileNameExtensionFilter(json ? "JSON" : "CSV", json ? "json" : "csv"));
        chooser.setSelectedFile(new File("alerts-export." + (json ? "json" : "csv")));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File file = chooser.getSelectedFile();
        if (!json && !file.getName().toLowerCase().endsWith(".csv")) file = new File(file.getPath() + ".csv");
        if (json && !file.getName().toLowerCase().endsWith(".json")) file = new File(file.getPath() + ".json");
        try {
            if (json) ExportUtil.exportAlertsJson(alerts, file);
            else ExportUtil.exportAlertsCsv(alerts, file);
            setStatus("  Exported " + alerts.size() + " alerts to " + file.getName(), new Color(50, 180, 90));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Export failed:\n" + ex.getMessage(), "Export failed",
                JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportCaseBundle() {
        if (currentCaptureFile == null) {
            JOptionPane.showMessageDialog(this, "Open or load a capture before exporting a case bundle.",
                "Nothing to export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (engine.getTotalCaptured() == 0) {
            JOptionPane.showMessageDialog(this, "Replay the capture before exporting a case bundle.",
                "Nothing to export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export case bundle");
        chooser.setFileFilter(new FileNameExtensionFilter("ZIP", "zip"));
        chooser.setSelectedFile(new File("case-bundle.zip"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase().endsWith(".zip")) file = new File(file.getPath() + ".zip");
        try {
            CaseBundle.export(currentCaptureFile, engine.getCapturedPackets(),
                engine.getFilteredPackets(), engine.getThreatDetector().getAlertHistory(),
                currentSkipped, currentSkippedReasons, file);
            setStatus("  Exported case bundle with " + engine.getThreatDetector().getAlertCount()
                + " alert(s) to " + file.getName(), new Color(50, 180, 90));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Case bundle export failed:\n" + ex.getMessage(),
                "Export failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void updateCaptureButtons() {
        boolean running = engine.getState() == CaptureEngine.CaptureState.RUNNING;
        boolean paused = engine.getState() == CaptureEngine.CaptureState.PAUSED;
        startBtn.setEnabled(!running);
        startBtn.setText(engine.isReplayMode() ? "  PLAY REPLAY  " : "  START  ");
        pauseBtn.setEnabled(running || paused);
        pauseBtn.setText(paused ? "  RESUME  " : "  PAUSE  ");
        pauseBtn.setBackground(paused ? new Color(0, 110, 160) : new Color(160, 100, 0));
        stopBtn.setEnabled(running || paused);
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
            updateCaptureButtons();
        }

        private void onPause() {
            if (engine.getState() == CaptureEngine.CaptureState.RUNNING) {
                engine.pause();
            } else if (engine.getState() == CaptureEngine.CaptureState.PAUSED) {
                engine.resume();
            }
            updateCaptureButtons();
        }

        private void onStop() {
            engine.stop();
            refreshSources();
            updateCaptureButtons();
            showPage(0);
        }

        private void onClear() {
            engine.clear();
            refreshSources();
            tableModel.clear();
            alertTableModel.clear();
            ipTableModel.clear();
            blockedIPModel.clear();
            detailArea.setText("  Click any row above to inspect the full packet details here.");
            tabbedPane.setTitleAt(2, "  Security  ");
            updateStats();
            updateCaptureButtons();
            currentPage = 0;
            showPage(0);
        }

    private void showPage(int page) {
        java.util.List<Packet> source = engine.getFilteredPackets();
        int total = source.size();
        int pages = Math.max(1, (total + PAGE_SIZE - 1) / PAGE_SIZE);
        currentPage = Math.max(0, Math.min(page, pages - 1));
        tableModel.clear();
        int start = currentPage * PAGE_SIZE;
        int end = Math.min(total, start + PAGE_SIZE);
        for (int i = start; i < end; i++) tableModel.addPacket(source.get(i));
        pageLabel.setText("Page " + (currentPage + 1) + "/" + pages + " • " + total + " packets");
        prevPage.setEnabled(currentPage > 0);
        nextPage.setEnabled(currentPage < pages - 1);
    }

    private void refreshSources() {
        if (sourceTableModel == null || sourceVisual == null) return;
        SourceSummary summary = SourceSummary.from(engine.getCapturedPackets());
        sourceTableModel.setFlows(summary.flows());
        sourceVisual.setFlows(summary.flows());
        if (sourceTableModel.getFlowCount() == 0) sourceTable.clearSelection();
    }

    private void onFilterSelectedFlow() {
        if (sourceTableModel == null) return;
        int row = sourceTable.getSelectedRow();
        if (row < 0) {
            JOptionPane.showMessageDialog(this, "Select a flow in the Sources table first.",
                "No flow selected", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        row = sourceTable.convertRowIndexToModel(row);
        SourceFlow flow = sourceTableModel.getFlowAt(row);
        engine.setFilter(FilterFactory.byFlow(
            flow.getSourceIP(), flow.getDestinationIP(), flow.getProtocol()));
        showPage(0);
        setStatus("  Filtered to observed flow " + flow.getSourceIP() + " -> "
            + flow.getDestinationIP() + " (" + flow.getProtocol() + ")",
            new Color(80, 160, 220));
    }

    private void onApplyFilter() {
        java.util.List<Filterable> filters = new ArrayList<>();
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
        if (filters.isEmpty()) engine.clearFilter();
        else if (filters.size() == 1) engine.setFilter(filters.get(0));
        else engine.setFilter(FilterFactory.combined(filters));
        showPage(0);
    }

    private void onClearFilter() {
        protocolFilter.setSelectedIndex(0);
        ipFilter.setText(""); portFilter.setText("");
        engine.clearFilter();
        showPage(0);
    }

    private void onPacketSelected() {
        int row = packetTable.getSelectedRow();
        if (row >= 0 && row < tableModel.getPacketCount()) {
            Packet packet = tableModel.getPacketAt(row);
            ApplicationInfo info = ApplicationInfo.from(packet);
            ProcessAttributionEvent attribute = attributionMatcher.match(packet);
            String process = attribute == null
                ? "unknown (no matching attribution event)"
                : attribute.process() + " (PID " + attribute.pid() + ")";
            String image = attribute == null || attribute.image() == null || attribute.image().isBlank()
                ? "(none recorded)" : attribute.image();
            String vpn = attribute == null
                ? "unknown (no attribution log)"
                : attribute.vpn() == null
                    ? "unknown (no capture metadata)"
                    : attribute.vpn() ? "host is using VPN" : "no (per attribution log)";
            detailArea.setText("Process     : " + process
                + "\nImage       : " + image
                + "\nAttribution : " + (attribute == null ? "none" : "attribution log")
                + "\nVPN / tunnel: " + vpn
                + "\nRemote app  : " + info.remoteApp()
                + "\nLocal app   : " + info.localApp()
                + "\nPacket type : " + info.packetType()
                + "\n\n" + packet.getDetailInfo());
        }
    }

    private void onUnblockSelected() {
            String sel = blockedIPList.getSelectedValue();
            if (sel != null) { engine.getThreatDetector().unblockIP(sel); refreshBlockedIPs(); updateStats(); ipTableModel.fireTableDataChanged(); }
        }

        private void onUnblockAll() {
            engine.getThreatDetector().unblockAll(); refreshBlockedIPs(); updateStats(); ipTableModel.fireTableDataChanged();
        }

        private void onBlockSelected() {
            int row = alertTable.getSelectedRow();
            if (row < 0 || row >= alertTableModel.getRowCount()) {
                JOptionPane.showMessageDialog(this, "Select an alert first.", "No alert selected",
                    JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            ThreatAlert alert = alertTableModel.getAlertAt(row);
            int choice = JOptionPane.showConfirmDialog(this,
                "Block " + alert.getSourceIP() + "? Packets from this IP will be dropped.",
                "Confirm block", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.YES_OPTION) return;
            if (engine.getThreatDetector().blockIP(alert.getSourceIP())) {
                alertTableModel.fireTableDataChanged();
                refreshBlockedIPs();
                updateStats();
                ipTableModel.fireTableDataChanged();
            } else {
                JOptionPane.showMessageDialog(this, "That IP is already allowed or blocked.", "No change",
                    JOptionPane.INFORMATION_MESSAGE);
            }
        }

        private void onAllowSelected() {
            int row = alertTable.getSelectedRow();
            if (row < 0 || row >= alertTableModel.getRowCount()) {
                JOptionPane.showMessageDialog(this, "Select an alert first.", "No alert selected",
                    JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            ThreatAlert alert = alertTableModel.getAlertAt(row);
            engine.getThreatDetector().allowIP(alert.getSourceIP());
            alertTableModel.fireTableDataChanged();
            refreshBlockedIPs();
            updateStats();
            ipTableModel.fireTableDataChanged();
        }

    //Helpers
    private void refreshBlockedIPs() {
        blockedIPModel.clear();
        engine.getThreatDetector().getBlockedIPs().forEach(blockedIPModel::addElement);
        blockedCountLabel.setText("Blocked IPs: " + engine.getThreatDetector().getBlockedCount());
                alertCountLabel.setText("Alerts: " + engine.getThreatDetector().getAlertCount());
                allowedCountLabel.setText("Allowed IPs: " + engine.getThreatDetector().getAllowedIPs().size());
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
            FlatButton b = new FlatButton(text, bg, fg, fontSize);
            b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            // Hover effect
            b.addMouseListener(new java.awt.event.MouseAdapter() {
                public void mouseEntered(java.awt.event.MouseEvent e) { b.setBackground(bg.brighter()); }
                public void mouseExited(java.awt.event.MouseEvent e)  { b.setBackground(bg); }
            });
            return b;
        }

        private static class FlatButton extends JButton {
            FlatButton(String text, Color bg, Color fg, int fontSize) {
                super(text);
                setBackground(bg);
                setForeground(fg);
                setFont(new Font("SansSerif", Font.BOLD, fontSize));
                setFocusPainted(false);
                setOpaque(false);
                setContentAreaFilled(false);
                setBorderPainted(false);
                setBorder(BorderFactory.createEmptyBorder(7, 14, 7, 14));
                setRolloverEnabled(false);
            }

            @Override
            protected void paintComponent(java.awt.Graphics g) {
                java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                Color bg = getBackground();
                g2.setColor(bg);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.setColor(bg.darker());
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
                g2.setColor(isEnabled() ? getForeground() : new Color(120, 120, 120));
                g2.setFont(getFont());
                java.awt.FontMetrics fm = g2.getFontMetrics();
                int x = (getWidth() - fm.stringWidth(getText())) / 2;
                int y = (getHeight() - fm.getHeight()) / 2 + fm.getAscent();
                g2.drawString(getText(), Math.max(0, x), y);
                g2.dispose();
            }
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
    private static class SourceTableModel extends DefaultTableModel {
        private static final String[] COLS = {
            "Source IP", "Destination IP", "Proto", "Packets",
            "Source ports", "Destination ports", "First", "Last", "Bytes"
        };
        private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
        private final java.util.List<SourceFlow> flows = new ArrayList<>();

        public SourceTableModel() { super(COLS, 0); }

        public void setFlows(java.util.List<SourceFlow> newFlows) {
            flows.clear();
            if (newFlows != null) flows.addAll(newFlows);
            setRowCount(0);
            for (SourceFlow flow : flows) {
                addRow(new Object[]{
                    flow.getSourceIP(), flow.getDestinationIP(), flow.getProtocol(),
                    flow.getPacketCount(), flow.getSourcePortLabel(),
                    flow.getDestinationPortLabel(), time(flow.getFirstTimestamp()),
                    time(flow.getLastTimestamp()), String.format("%,d", flow.getTotalBytes())
                });
            }
        }

        public void clear() {
            flows.clear();
            setRowCount(0);
        }

        public int getFlowCount() { return flows.size(); }
        public SourceFlow getFlowAt(int row) { return flows.get(row); }
        public boolean isCellEditable(int r, int c) { return false; }

        private static String time(LocalDateTime value) {
            return value == null ? "—" : value.format(TIME);
        }
    }

    private static class SourceVisualPanel extends JPanel {
        private final java.util.List<SourceFlow> flows = new ArrayList<>();

        SourceVisualPanel() {
            setBackground(new Color(32, 32, 38));
            setPreferredSize(new Dimension(0, 220));
        }

        public void setFlows(java.util.List<SourceFlow> newFlows) {
            flows.clear();
            if (newFlows != null) {
                int limit = Math.min(6, newFlows.size());
                for (int i = 0; i < limit; i++) flows.add(newFlows.get(i));
            }
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getWidth() <= 0 || getHeight() <= 0) return;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            if (flows.isEmpty()) {
                g2.setColor(new Color(190, 190, 200));
                g2.setFont(new Font("SansSerif", Font.PLAIN, 13));
                g2.drawString("Load or replay a capture to see observed flows.", 16, 34);
                g2.dispose();
                return;
            }

            g2.setFont(new Font("SansSerif", Font.PLAIN, 11));
            FontMetrics metrics = g2.getFontMetrics();
            int max = Math.max(1, flows.get(0).getPacketCount());
            int top = 12, bottom = 8;
            int rowHeight = Math.max(24, (getHeight() - top - bottom) / flows.size());
            int labelWidth = Math.min(360, getWidth() / 3);
            int barX = labelWidth + 18;
            int barMax = Math.max(80, getWidth() - barX - 110);
            for (int i = 0; i < flows.size(); i++) {
                SourceFlow flow = flows.get(i);
                int y = top + i * rowHeight;
                String label = flow.getSourceIP() + " → " + flow.getDestinationIP()
                    + "  (" + flow.getProtocol() + ")";
                if (metrics.stringWidth(label) > labelWidth)
                    label = truncate(metrics, label, labelWidth);
                g2.setColor(new Color(210, 210, 220));
                g2.drawString(label, 12, y + Math.max(12, rowHeight / 2));

                int barH = Math.max(8, rowHeight - 14);
                int barY = y + (rowHeight - barH) / 2;
                int barW = Math.max(8, (int) Math.round(barMax
                    * (double) flow.getPacketCount() / max));
                g2.setColor(new Color(55, 55, 65));
                g2.fillRoundRect(barX, barY, barMax, barH, 6, 6);
                g2.setColor(protocolColor(flow.getProtocol()));
                g2.fillRoundRect(barX, barY, Math.min(barMax, barW), barH, 6, 6);
                g2.setColor(Color.WHITE);
                g2.drawString(flow.getPacketCount() + " pkts",
                    barX + barMax + 8, y + Math.max(12, rowHeight / 2));
            }
            g2.dispose();
        }

        private static Color protocolColor(String protocol) {
            return switch (protocol) {
                case "TCP", "HTTP" -> new Color(90, 160, 255);
                case "UDP" -> new Color(255, 175, 70);
                case "ICMP" -> new Color(255, 225, 90);
                default -> new Color(180, 180, 190);
            };
        }

        private static String truncate(FontMetrics metrics, String text, int maxWidth) {
            if (metrics.stringWidth(text) <= maxWidth) return text;
            String out = text;
            while (out.length() > 0 && metrics.stringWidth(out + "…") > maxWidth)
                out = out.substring(0, out.length() - 1);
            return out + "…";
        }
    }

    private static class PacketTableModel extends DefaultTableModel {
        private final java.util.List<Packet> packets = new ArrayList<>();
        private static final String[] COLS = {
            "#","Time","Proto","Source IP","Dest IP","Size","Geolocation","Remote App","Process / Owning App","Packet Type","Summary"
        };
        public PacketTableModel() { super(COLS, 0); }

        private AttributionMatcher matcher = AttributionMatcher.empty();

        public void setMatcher(AttributionMatcher matcher) {
            this.matcher = matcher == null ? AttributionMatcher.empty() : matcher;
        }

        public void addPacket(Packet p) {
            packets.add(p);
            ApplicationInfo info = ApplicationInfo.from(p);
            ProcessAttributionEvent attribute = matcher.match(p);
            addRow(new Object[]{
                p.getId(), p.getFormattedTime(), p.getProtocol(),
                p.getSourceIP(), p.getDestinationIP(), p.getPacketSize(),
                geoLookup(p.getSourceIP()), info.remoteApp(),
                AttributionMatcher.describe(attribute), info.packetType(),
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
        private final java.util.List<ThreatAlert> alerts = new ArrayList<>();
        private static final String[] COLS = {
                    "Time","Level","Attack Type","Source IP","Destination","Count","Window","Blocked?","Evidence"
                };
                public AlertTableModel() { super(COLS, 0); }

                public void addAlert(ThreatAlert a) {
                    alerts.add(a);
                    addRow(new Object[]{
                        a.getFormattedTime(), a.getLevel().getLabel(),
                        a.getAttackType().getName(), a.getSourceIP(),
                        a.getDestinationIP() == null ? "" : a.getDestinationIP(),
                        a.getPacketCount(), a.getWindowSeconds(),
                        a.isBlocked() ? "YES" : "--", a.getEvidence()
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
