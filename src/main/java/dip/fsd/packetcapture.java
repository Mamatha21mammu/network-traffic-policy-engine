
package dip.fsd;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;

import java.util.List;
import java.util.Scanner;

public class packetcapture {

    private static final int CAPTURE_DURATION_SECONDS = 60;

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

            System.out.println("\nSingle-threaded benchmark started...");
            System.out.println("Duration: "
                    + CAPTURE_DURATION_SECONDS + " seconds");
            System.out.println("Waiting for packets...\n");

            long startTime = System.nanoTime();

            while (System.nanoTime() - startTime
                    < CAPTURE_DURATION_SECONDS * 1_000_000_000L) {

                // Dispatch at most one packet, then return to the timer check.
                handle.dispatch(1, packet -> {

                    stats.captured++;

                    long processingStart = System.nanoTime();

                    processPacket(packet, detector, stats);

                    stats.processingNanos +=
                            System.nanoTime() - processingStart;

                    stats.processed++;
                });
            }

            long endTime = System.nanoTime();

            double elapsedSeconds =
                    (endTime - startTime) / 1_000_000_000.0;

            printResults(stats, elapsedSeconds);
        }
    }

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
