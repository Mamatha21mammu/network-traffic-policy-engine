package dip.fsd.engine;

import org.pcap4j.core.*;
import org.pcap4j.packet.namednumber.DataLinkType;

import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.List;
import java.util.Scanner;

/**
 * Records live traffic from a real interface into a .pcap file.
 * Nothing else happens in the loop, so no packets are lost to slow processing.
 * Replay the file with the benchmark as many times as you like.
 */
public final class LiveCapture {

    private LiveCapture() { }

    public static void captureToFile(int seconds, Path out) throws Exception {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
        if (devices == null || devices.isEmpty()) {
            System.out.println("No network interfaces found");
            return;
        }
        for (int i = 0; i < devices.size(); i++) {
            System.out.println(i + " : " + devices.get(i).getName() + " - " + devices.get(i).getDescription());
        }
        System.out.print("Enter interface number: ");
        int index = new Scanner(System.in).nextInt();
        if (index < 0 || index >= devices.size()) {
            System.out.println("Invalid interface number");
            return;
        }

        try (PcapHandle handle = devices.get(index).openLive(
                65536, PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, 100);
             PcapFile.Writer writer = new PcapFile.Writer(out)) {

            if (!DataLinkType.EN10MB.equals(handle.getDlt())) {
                System.out.println("Interface is not Ethernet-framed (" + handle.getDlt() + "); pick another one.");
                return;
            }

            System.out.println("Capturing for " + seconds + " s -> " + out + "  (browse / stream something now)");
            long end = System.nanoTime() + seconds * 1_000_000_000L;
            long count = 0;
            while (System.nanoTime() < end) {
                byte[] raw = handle.getNextRawPacket();     // null on read timeout
                if (raw == null) continue;
                Timestamp ts = handle.getTimestamp();
                writer.write(raw, (ts.getTime() / 1000) * 1_000_000L + ts.getNanos() / 1000);
                count++;
            }
            System.out.println("Saved " + count + " packets to " + out);
        }
    }
}
