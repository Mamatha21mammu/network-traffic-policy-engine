package dip.fsd;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;

import dip.fsd.engine.AlertSink;
import dip.fsd.engine.DetectionConfig;
import dip.fsd.engine.EngineContext;
import dip.fsd.engine.Frame;
import dip.fsd.engine.PacketAnalyzer;
import dip.fsd.engine.Report;
import dip.fsd.engine.Result;
import dip.fsd.engine.RuleManager;
import dip.fsd.engine.RuleSet;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.List;
import java.util.Scanner;
import java.util.concurrent.atomic.AtomicBoolean;

public class packetcapture {

    private static final int CAPTURE_DURATION_SECONDS = 60;

    // Set -DshowPackets=false to hide the per-packet raw/parsed dump (only alerts and reports stay on screen).
    private static final boolean SHOW_PACKETS =
            !"false".equalsIgnoreCase(System.getProperty("showPackets", "true"));

    static class Stats {
        long captured = 0;
        long processed = 0;

        long ipv4 = 0;
        long ipv6 = 0;
        long arp = 0;

        long tcp = 0;
        long udp = 0;
        long icmp = 0;

        long alerts = 0;
        long processingNanos = 0;
    }

    public static void capture() throws Exception {

        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        if (devices == null || devices.isEmpty()) {
            System.out.println("No network interfaces found");
            return;
        }

        for (int i = 0; i < devices.size(); i++) {
            System.out.println(i + " : " + devices.get(i).getName()
                    + " - " + devices.get(i).getDescription());
        }

        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter interface number: ");
        int index = scanner.nextInt();

        if (index < 0 || index >= devices.size()) {
            System.out.println("Invalid interface number");
            return;
        }

        PcapNetworkInterface device = devices.get(index);

        try (PcapHandle handle = device.openLive(
                65536,
                PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS,
                1000)) {

            PortScanDetector detector = new PortScanDetector();
            Stats stats = new Stats();

            // PHASE 5: the detection engine runs alongside the original processing below
            Phase5 phase5 = Phase5.start();
            phase5.installStopHook();   // Ctrl+C now ends the capture and prints the reports

            System.out.println("\nSingle-threaded benchmark started...");
            System.out.println("Duration: "
                    + CAPTURE_DURATION_SECONDS + " seconds");
            System.out.println("Press Ctrl+C at any time to stop early and see the results.");
            System.out.println("Waiting for packets...\n");

            long startTime = System.nanoTime();

            while (!phase5.stopRequested() && System.nanoTime() - startTime
                    < CAPTURE_DURATION_SECONDS * 1_000_000_000L) {

                phase5.reloadRulesIfDue();

                handle.dispatch(1, (Packet packet) -> {

                    stats.captured++;

                    if (SHOW_PACKETS) {
                        System.out.println("\n========================================");
                        System.out.println("Packet Number: " + stats.captured);
                        System.out.println("Packet Size: "
                                + packet.length() + " bytes");

                        // STEP 1: Print raw packet
                        printRawPacket(packet.getRawData());

                        // STEP 2: Print parsed packet
                        printParsedPacket(packet);
                    }

                    long processingStart = System.nanoTime();

                    // STEP 3: Existing processing and detection
                    processPacket(packet, detector, stats);

                    stats.processingNanos +=
                            System.nanoTime() - processingStart;

                    stats.processed++;

                    // STEP 4 (Phase 5): the same packet through the new engine.
                    // Kept after the timing above so the original benchmark numbers are unchanged.
                    phase5.onPacket(packet, Phase5.timestampOf(handle));
                });
            }

            long endTime = System.nanoTime();

            if (phase5.stopRequested()) {
                System.out.println("\nCtrl+C received: stopping and building the results ...");
            }

            double elapsedSeconds =
                    (endTime - startTime) / 1_000_000_000.0;

            printResults(stats, elapsedSeconds);

            // PHASE 5: final report of the engine (applications, domains, alerts)
            phase5.finish(stats.captured, endTime - startTime);
        }
    }

    // ==========================================
    // PHASE 5 ENGINE HOOK
    // ==========================================

    /**
     * Connects the Phase 5 engine (flows, rules, detectors, alerts) to this capture loop.
     * It only ADDS output and never changes the original counters or printing.
     *
     * Optional settings (java -D...):
     *   -Drules=path/to/rules.txt   rules file (default: rules.example.txt in the working folder)
     *   -DrulesOnly=true            alert only for traffic that matches the rules file
     */
    static final class Phase5 {

        private final RuleManager rules;
        private final EngineContext context;
        private final PacketAnalyzer analyzer;
        private long lastRuleCheck = System.nanoTime();
        private final AtomicBoolean stop = new AtomicBoolean();

        private Phase5(RuleManager rules, EngineContext context) {
            this.rules = rules;
            this.context = context;
            this.analyzer = new PacketAnalyzer(context);
        }

        static Phase5 start() throws Exception {
            RuleManager rules = new RuleManager();
            Path file = Path.of(System.getProperty("rules", "rules.example.txt"));

            if (Files.exists(file)) {
                RuleSet set = rules.load(file);
                System.out.println("\nPhase 5 rules: " + set.summary() + " from " + file);
                for (String w : set.warnings()) {
                    System.out.println("  [rules] warning: " + w);
                }
            } else {
                System.out.println("\nPhase 5 rules: none (" + file
                        + " not found), built-in detectors only");
            }

            DetectionConfig config = new DetectionConfig();
            EngineContext context = new EngineContext(rules, config,
                    AlertSink.perSite(new AlertSink.Console(), config.alertCooldownMs));
            context.ruleAlertsOnly = Boolean.getBoolean("rulesOnly");
            return new Phase5(rules, context);
        }

        /**
         * Makes Ctrl+C a clean stop: it only raises a flag. The capture loop notices the flag, ends,
         * and the benchmark results and the Phase 5 report are printed before Java exits.
         */
        void installStopHook() {
            Thread mainThread = Thread.currentThread();
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                stop.set(true);
                try {
                    mainThread.join();          // wait until main has printed the results
                } catch (InterruptedException ignored) {
                    // exiting anyway
                }
            }));
        }

        boolean stopRequested() { return stop.get(); }

        /** Picks up edits to the rules file while the capture is running (checked every 2 seconds). */
        void reloadRulesIfDue() {
            long now = System.nanoTime();
            if (now - lastRuleCheck < 2_000_000_000L) return;
            lastRuleCheck = now;
            RuleSet reloaded = rules.reloadIfChanged();
            if (reloaded != null) {
                System.out.println("[rules] reloaded: " + reloaded.summary());
            }
        }

        void onPacket(Packet packet, long timestampMillis) {
            analyzer.process(new Frame(packet.getRawData(), timestampMillis));
        }

        void finish(long captured, long nanos) {
            analyzer.finish();
            dip.fsd.engine.Stats engineStats = analyzer.stats();
            context.finalizeInto(engineStats);
            Report.print(new Result("packetcapture + Phase 5 engine", 1,
                    captured, engineStats, nanos, 0), 25, -1);
        }

        /** Capture time of the packet being handled (falls back to the clock if the library has none). */
        static long timestampOf(PcapHandle handle) {
            try {
                Timestamp t = handle.getTimestamp();
                if (t != null) return t.getTime();
            } catch (RuntimeException ignored) {
                // use the clock below
            }
            return System.currentTimeMillis();
        }
    }

    // ==========================================
    // RAW PACKET PRINTING
    // ==========================================

    private static void printRawPacket(byte[] rawData) {

        System.out.println("\n---------- RAW PACKET ----------");

        for (int i = 0; i < rawData.length; i++) {

            System.out.printf("%02X ", rawData[i] & 0xFF);

            // Print 16 bytes per line
            if ((i + 1) % 16 == 0) {
                System.out.println();
            }
        }

        System.out.println();
    }

    // ==========================================
    // PACKET PARSING
    // ==========================================

    private static void printParsedPacket(Packet packet) {

        System.out.println("\n--------- PARSED PACKET ---------");

        // 1. ETHERNET HEADER

        EthernetPacket ethernet = packet.get(EthernetPacket.class);

        if (ethernet != null) {

            EthernetPacket.EthernetHeader eth = ethernet.getHeader();

            System.out.println("Source MAC: " + eth.getSrcAddr());

            System.out.println("Destination MAC: " + eth.getDstAddr());

            System.out.println("EtherType: " + eth.getType());
        }

        // 2. NETWORK LAYER

        IpV4Packet ip4 = packet.get(IpV4Packet.class);
        IpV6Packet ip6 = packet.get(IpV6Packet.class);

        if (ip4 != null) {

            System.out.println("Network Protocol: IPv4");

            System.out.println("Source IP: "
                    + ip4.getHeader().getSrcAddr().getHostAddress());

            System.out.println("Destination IP: "
                    + ip4.getHeader().getDstAddr().getHostAddress());

            System.out.println("TTL: "
                    + (ip4.getHeader().getTtl() & 0xFF));

        } else if (ip6 != null) {

            System.out.println("Network Protocol: IPv6");

            System.out.println("Source IP: "
                    + ip6.getHeader().getSrcAddr().getHostAddress());

            System.out.println("Destination IP: "
                    + ip6.getHeader().getDstAddr().getHostAddress());

            System.out.println("Hop Limit: "
                    + (ip6.getHeader().getHopLimit() & 0xFF));

        } else if (packet.contains(ArpPacket.class)) {

            ArpPacket arp = packet.get(ArpPacket.class);

            System.out.println("Protocol: ARP");

            System.out.println("Operation: "
                    + arp.getHeader().getOperation());

            System.out.println("Source IP: "
                    + arp.getHeader().getSrcProtocolAddr().getHostAddress());

            System.out.println("Destination IP: "
                    + arp.getHeader().getDstProtocolAddr().getHostAddress());

            System.out.println("========================================");

            return;

        } else {

            System.out.println("Network Protocol: Other");
        }

        // 3. TRANSPORT LAYER

        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);

        // TCP PACKET

        if (tcp != null) {

            TcpPacket.TcpHeader t = tcp.getHeader();

            System.out.println("Transport Protocol: TCP");

            System.out.println("Source Port: "
                    + t.getSrcPort().valueAsInt());

            System.out.println("Destination Port: "
                    + t.getDstPort().valueAsInt());

            // TCP FLAGS

            System.out.println("SYN: " + t.getSyn());
            System.out.println("ACK: " + t.getAck());
            System.out.println("FIN: " + t.getFin());
            System.out.println("RST: " + t.getRst());
            System.out.println("PSH: " + t.getPsh());
            System.out.println("URG: " + t.getUrg());

            System.out.println("Sequence Number: "
                    + Integer.toUnsignedLong(t.getSequenceNumber()));

            System.out.println("Acknowledgement Number: "
                    + Integer.toUnsignedLong(t.getAcknowledgmentNumber()));

            int payloadSize = tcp.getPayload() == null
                    ? 0 : tcp.getPayload().length();

            System.out.println("Payload Size: "
                    + payloadSize + " bytes");

        // UDP PACKET

        } else if (udp != null) {

            UdpPacket.UdpHeader u = udp.getHeader();

            System.out.println("Transport Protocol: UDP");

            System.out.println("Source Port: "
                    + u.getSrcPort().valueAsInt());

            System.out.println("Destination Port: "
                    + u.getDstPort().valueAsInt());

            int payloadSize = udp.getPayload() == null
                    ? 0 : udp.getPayload().length();

            System.out.println("Payload Size: "
                    + payloadSize + " bytes");

        // ICMP PACKETS

        } else if (packet.contains(IcmpV4CommonPacket.class)) {

            System.out.println("Protocol: ICMPv4");

        } else if (packet.contains(IcmpV6CommonPacket.class)) {

            System.out.println("Protocol: ICMPv6");

        } else {

            System.out.println("Transport Protocol: Other");
        }

        System.out.println("========================================");
    }

    // ==========================================
    // ORIGINAL PACKET PROCESSING LOGIC
    // ==========================================

    private static void processPacket(
            Packet packet,
            PortScanDetector detector,
            Stats stats) {

        IpV4Packet ip4 = packet.get(IpV4Packet.class);
        IpV6Packet ip6 = packet.get(IpV6Packet.class);

        String src;
        String dst;

        if (ip4 != null) {

            stats.ipv4++;

            src = ip4.getHeader().getSrcAddr().getHostAddress();
            dst = ip4.getHeader().getDstAddr().getHostAddress();

        } else if (ip6 != null) {

            stats.ipv6++;

            src = ip6.getHeader().getSrcAddr().getHostAddress();
            dst = ip6.getHeader().getDstAddr().getHostAddress();

        } else if (packet.contains(ArpPacket.class)) {

            stats.arp++;
            return;

        } else {
            return;
        }

        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        IcmpV4CommonPacket icmp =
                packet.get(IcmpV4CommonPacket.class);

        if (tcp != null) {

            stats.tcp++;

            TcpPacket.TcpHeader t = tcp.getHeader();

            if (t.getSyn() && !t.getAck()) {

                PortScanDetector.Level level = detector.record(
                        src,
                        dst,
                        t.getDstPort().valueAsInt(),
                        System.currentTimeMillis()
                );

                if (level != PortScanDetector.Level.NORMAL) {
                    stats.alerts++;
                }
            }

        } else if (udp != null) {

            stats.udp++;

        } else if (icmp != null) {

            stats.icmp++;
        }
    }

    // ==========================================
    // ORIGINAL BENCHMARK RESULTS
    // ==========================================

    private static void printResults(
            Stats stats,
            double elapsedSeconds) {

        double packetsPerSecond =
                elapsedSeconds == 0 ? 0 :
                stats.processed / elapsedSeconds;

        double averageProcessingTime =
                stats.processed == 0 ? 0 :
                stats.processingNanos / (double) stats.processed / 1000.0;

        System.out.println("\n========== BENCHMARK RESULTS ==========");

        System.out.println("Duration: "
                + String.format("%.2f", elapsedSeconds) + " seconds");

        System.out.println("Packets received by Java: " + stats.captured);
        System.out.println("Packets processed: " + stats.processed);

        System.out.println("\nProtocol statistics:");

        System.out.println("IPv4: " + stats.ipv4);
        System.out.println("IPv6: " + stats.ipv6);
        System.out.println("ARP: " + stats.arp);

        System.out.println("TCP: " + stats.tcp);
        System.out.println("UDP: " + stats.udp);
        System.out.println("ICMP: " + stats.icmp);

        System.out.println("\nSecurity:");
        System.out.println("Alerts: " + stats.alerts);

        System.out.println("\nPerformance:");

        System.out.println("Packets per second: "
                + String.format("%.2f", packetsPerSecond));

        System.out.println("Average processing time per packet: "
                + String.format("%.2f", averageProcessingTime)
                + " microseconds");

        System.out.println("=======================================");
    }

    public static void main(String[] args) throws Exception {
        capture();
    }
}
