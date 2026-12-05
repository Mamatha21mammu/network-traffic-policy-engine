package dip.fsd.engine;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.*;
import java.util.*;

/** Minimal classic .pcap reader/writer (Ethernet only). No native library needed. */
public final class PcapFile {

    private PcapFile() { }

    public static List<Frame> read(Path path) throws IOException {
        byte[] all = Files.readAllBytes(path);
        if (all.length < 4) throw new IOException("Not a pcap file (too small): " + path);

        ByteBuffer bb = ByteBuffer.wrap(all);                 // big-endian by default
        ByteOrder order;
        boolean nanos = false;
        switch (bb.getInt(0)) {
            case 0xa1b2c3d4 -> order = ByteOrder.BIG_ENDIAN;
            case 0xd4c3b2a1 -> order = ByteOrder.LITTLE_ENDIAN;
            case 0xa1b23c4d -> { order = ByteOrder.BIG_ENDIAN;    nanos = true; }
            case 0x4d3cb2a1 -> { order = ByteOrder.LITTLE_ENDIAN; nanos = true; }
            case 0x0a0d0d0a -> throw new IOException(
                    "This is a pcapng file (Wireshark's default). Use File > Save As > "
                  + "'Wireshark/tcpdump - pcap', or capture with: capture <seconds> <out.pcap>");
            default -> throw new IOException("Unrecognised capture file format: " + path);
        }
        if (all.length < 24) throw new IOException("Truncated pcap header: " + path);
        bb.order(order);

        int linkType = bb.getInt(20);
        if (linkType != 1) throw new IOException("Only Ethernet captures are supported (link type " + linkType + ")");

        List<Frame> frames = new ArrayList<>();
        int pos = 24;
        while (pos + 16 <= all.length) {
            long sec  = bb.getInt(pos)     & 0xFFFFFFFFL;
            long frac = bb.getInt(pos + 4) & 0xFFFFFFFFL;
            int incl  = bb.getInt(pos + 8);
            pos += 16;
            if (incl < 0 || pos + incl > all.length) break;   // truncated tail
            long ms = sec * 1000 + (nanos ? frac / 1_000_000 : frac / 1000);
            frames.add(new Frame(Arrays.copyOfRange(all, pos, pos + incl), ms));
            pos += incl;
        }
        return frames;
    }

    /** Writes a classic little-endian, microsecond-precision pcap file. */
    public static final class Writer implements Closeable {
        private final OutputStream out;
        private final ByteBuffer rec = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);

        public Writer(Path path) throws IOException {
            out = new BufferedOutputStream(Files.newOutputStream(path), 1 << 20);
            ByteBuffer h = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            h.putInt(0xa1b2c3d4).putShort((short) 2).putShort((short) 4)
             .putInt(0).putInt(0).putInt(65535).putInt(1);
            out.write(h.array());
        }

        public void write(byte[] data, long tsMicros) throws IOException {
            rec.clear();
            rec.putInt((int) (tsMicros / 1_000_000)).putInt((int) (tsMicros % 1_000_000))
               .putInt(data.length).putInt(data.length);
            out.write(rec.array());
            out.write(data);
        }

        @Override public void close() throws IOException { out.close(); }
    }
}
