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
            byte[] pl = payloadOf(tcp.getPayload());
            if (pl != null) {
                if (DomainExtractor.isClientHello(pl)) {                 // HTTPS: first packet of a connection
                    stats.tlsClientHello++;
                    String sni = DomainExtractor.sni(pl);
                    if (sni != null) { stats.tlsSni++; stats.domain(sni).tls++; }
                } else {
                    String host = DomainExtractor.httpHost(pl);          // plain HTTP request
                    if (host != null) { stats.httpHost++; stats.domain(host).http++; }
                }
            }
        } else if (udp != null) {
            stats.udp++;
            UdpPacket.UdpHeader u = udp.getHeader();
            if (u.getDstPort().valueAsInt() == 53) {                     // DNS question going to a resolver
                String name = DomainExtractor.dnsQuery(payloadOf(udp.getPayload()));
                if (name != null) { stats.dnsQueries++; stats.domain(name).dns++; }
            }
        } else if (icmp != null) {
            stats.icmp++;
        }
    }

    private static byte[] payloadOf(Packet payload) {
        return payload == null ? null : payload.getRawData();
    }
}
