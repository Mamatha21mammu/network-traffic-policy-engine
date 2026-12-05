package dip.fsd.engine;

import dip.fsd.PortScanDetector;
import org.pcap4j.packet.*;

/**
 * The per-packet work: parse -> analyze -> detect.
 * Same logic as packetcapture.processPacket(), but it works on raw bytes
 * and uses the packet's own capture time instead of System.currentTimeMillis().
 *
 * One analyzer = one owner thread. It holds its own detector + stats, so it
 * needs no synchronization.
 */
public final class PacketAnalyzer {

    private final PortScanDetector detector = new PortScanDetector();
    private final Stats stats = new Stats();

    public Stats stats() { return stats; }

    public void process(Frame frame) {
        byte[] raw = frame.data();
        stats.processed++;
        stats.bytes += raw.length;

        Packet packet;
        try {
            packet = EthernetPacket.newPacket(raw, 0, raw.length);   // the real parsing cost
        } catch (IllegalRawDataException e) {
            stats.malformed++;
            return;
        }

        IpV4Packet ip4 = packet.get(IpV4Packet.class);
        IpV6Packet ip6 = packet.get(IpV6Packet.class);
        String src, dst;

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
        IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);

        if (tcp != null) {
            stats.tcp++;
            TcpPacket.TcpHeader t = tcp.getHeader();
            if (t.getSyn() && !t.getAck()) {
                PortScanDetector.Level level = detector.record(
                        src, dst, t.getDstPort().valueAsInt(), frame.tsMillis());
                if (level != PortScanDetector.Level.NORMAL) stats.alerts++;
            }
        } else if (udp != null) {
            stats.udp++;
        } else if (icmp != null) {
            stats.icmp++;
        }
    }
}
