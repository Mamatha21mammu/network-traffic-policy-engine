package dip.fsd;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import java.util.List;
import java.util.Scanner;

public class packetcapture {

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

            System.out.println("\nCapturing live packets (Ctrl+C to stop)...\n");

            PortScanDetector detector = new PortScanDetector();

            while (true) {
                Packet packet = handle.getNextPacket();
                if (packet == null) continue;

                System.out.println("---------------------");
                System.out.println("Time: " + handle.getTimestamp());
                System.out.println("Captured length: " + packet.length() + " bytes");

                // Layer 2
                EthernetPacket eth = packet.get(EthernetPacket.class);
                if (eth != null) {
                    System.out.println("Src MAC: " + eth.getHeader().getSrcAddr());
                    System.out.println("Dst MAC: " + eth.getHeader().getDstAddr());
                    System.out.println("EtherType: " + eth.getHeader().getType());
                }

                // Layer 3
                IpV4Packet ip4 = packet.get(IpV4Packet.class);
                IpV6Packet ip6 = packet.get(IpV6Packet.class);
                String src;
                String dst;

                if (ip4 != null) {
                    IpV4Packet.IpV4Header h = ip4.getHeader();
                    src = h.getSrcAddr().getHostAddress();
                    dst = h.getDstAddr().getHostAddress();

                    System.out.println("Source IP: " + src);
                    System.out.println("Destination IP: " + dst);
                    System.out.println("Protocol: " + h.getProtocol());
                    System.out.println("TTL: " + (h.getTtl() & 0xFF));
                } else if (ip6 != null) {
                    IpV6Packet.IpV6Header h = ip6.getHeader();
                    src = h.getSrcAddr().getHostAddress();
                    dst = h.getDstAddr().getHostAddress();

                    System.out.println("Source IP: " + src);
                    System.out.println("Destination IP: " + dst);
                    System.out.println("Next Header: " + h.getNextHeader());
                    System.out.println("Hop Limit: " + (h.getHopLimit() & 0xFF));
                } else if (packet.contains(ArpPacket.class)) {
                    ArpPacket arp = packet.get(ArpPacket.class);
                    System.out.println("ARP " + arp.getHeader().getOperation()
                            + ": " + arp.getHeader().getSrcProtocolAddr()
                            + " -> " + arp.getHeader().getDstProtocolAddr());
                    continue;
                } else {
                    continue;
                }

                // Layer 4
                TcpPacket tcp = packet.get(TcpPacket.class);
                UdpPacket udp = packet.get(UdpPacket.class);
                IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);

                if (tcp != null) {
                    TcpPacket.TcpHeader t = tcp.getHeader();

                    if (t.getSyn() && !t.getAck()) {
                        PortScanDetector.Level lvl = detector.record(
                                src, dst,
                                t.getDstPort().valueAsInt(),
                                System.currentTimeMillis());

                        if (lvl != PortScanDetector.Level.NORMAL) {
                            System.out.println("ALERT: " + lvl + " from " + src
                                    + " (" + detector.distinctPorts(src, dst)
                                    + " ports in 10s)");
                        }
                    }

                    System.out.println("Src Port: " + t.getSrcPort().valueAsInt());
                    System.out.println("Dst Port: " + t.getDstPort().valueAsInt());
                    System.out.println("Flags: "
                            + (t.getSyn() ? "SYN " : "")
                            + (t.getAck() ? "ACK " : "")
                            + (t.getFin() ? "FIN " : "")
                            + (t.getRst() ? "RST " : "")
                            + (t.getPsh() ? "PSH " : ""));
                    System.out.println("Seq: " + t.getSequenceNumberAsLong()
                            + "  Ack: " + t.getAcknowledgmentNumberAsLong());
                } else if (udp != null) {
                    System.out.println("Src Port: " + udp.getHeader().getSrcPort().valueAsInt());
                    System.out.println("Dst Port: " + udp.getHeader().getDstPort().valueAsInt());
                } else if (icmp != null) {
                    System.out.println("ICMP type/code: " + icmp.getHeader().getType()
                            + "/" + icmp.getHeader().getCode());
                }

                // Payload
                Packet payload = (tcp != null) ? tcp.getPayload()
                        : (udp != null) ? udp.getPayload() : null;
                if (payload != null) {
                    System.out.println("Payload: " + payload.length() + " bytes");
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        capture();
    }
}