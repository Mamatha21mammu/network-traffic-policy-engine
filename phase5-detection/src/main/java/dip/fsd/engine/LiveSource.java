package dip.fsd.engine;

import org.pcap4j.core.*;
import org.pcap4j.packet.namednumber.DataLinkType;

import java.io.IOException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Scanner;

/** Packets from a real network interface (Npcap + Pcap4J). Raw bytes only: parsing happens in the workers. */
public final class LiveSource implements FrameSource {

    private final PcapHandle handle;
    private final String description;

    private LiveSource(PcapHandle handle, String description) { this.handle = handle; this.description = description; }

    public String description() { return description; }

    /** Lists interfaces, asks which one (unless ifaceIndex >= 0), and opens it. Returns null if nothing could be opened. */
    public static LiveSource open(int ifaceIndex) throws PcapNativeException, NotOpenException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
        if (devices == null || devices.isEmpty()) {
            System.out.println("No network interfaces found (is Npcap installed, and is this an Administrator shell?)");
            return null;
        }
        int index = ifaceIndex;
        if (index < 0) {
            for (int i = 0; i < devices.size(); i++) {
                System.out.println(i + " : " + devices.get(i).getName() + " - " + devices.get(i).getDescription());
            }
            System.out.print("Enter interface number: ");
            index = new Scanner(System.in).nextInt();
        }
        if (index < 0 || index >= devices.size()) {
            System.out.println("Invalid interface number");
            return null;
        }
        PcapNetworkInterface dev = devices.get(index);
        PcapHandle handle = dev.openLive(65536, PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, 100);
        if (!DataLinkType.EN10MB.equals(handle.getDlt())) {
            System.out.println("Interface is not Ethernet-framed (" + handle.getDlt() + "); pick another one.");
            handle.close();
            return null;
        }
        return new LiveSource(handle, dev.getDescription() != null ? dev.getDescription() : dev.getName());
    }

    @Override public Frame next() throws NotOpenException {
        byte[] raw = handle.getNextRawPacket();            // null when the 100 ms read timeout expires
        if (raw == null) return null;
        Timestamp ts = handle.getTimestamp();
        return new Frame(raw, ts.getTime());
    }

    @Override public boolean finished() { return false; }
    @Override public void close() { if (handle.isOpen()) handle.close(); }

    /** Wraps a source and also records every frame to a .pcap file (replayable later with `analyze`). */
    public static final class Recording implements FrameSource {
        private final FrameSource inner;
        private final PcapFile.Writer writer;

        public Recording(FrameSource inner, PcapFile.Writer writer) { this.inner = inner; this.writer = writer; }

        @Override public Frame next() throws Exception {
            Frame f = inner.next();
            if (f != null) writer.write(f.data(), f.tsMillis() * 1000);
            return f;
        }
        @Override public boolean finished() { return inner.finished(); }
        @Override public void close() throws IOException { inner.close(); writer.close(); }
    }
}
