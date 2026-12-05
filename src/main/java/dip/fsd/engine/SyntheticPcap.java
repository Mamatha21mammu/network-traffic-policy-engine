package dip.fsd.engine;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.Random;

/**
 * Generates a realistic-looking traffic mix (TCP/UDP/ICMP/ARP/IPv6) with
 * periodic port-scan bursts, so you can benchmark without capturing anything.
 */
public final class SyntheticPcap {

    private static final int SYN = 0x02, ACK = 0x10, PSH = 0x08, FIN = 0x01;

    private SyntheticPcap() { }

    public static void generate(int count, Path out, long seed) throws IOException {
        Random rnd = new Random(seed);
        long ts = 1_700_000_000_000_000L;                      // microseconds
        byte[] macA = {0x02, 0, 0, 0, 0, 1}, macB = {0x02, 0, 0, 0, 0, 2};
        int scanner = ip(192, 168, 1, 66), router = ip(192, 168, 1, 1);
        int nextScan = 5_000;

        try (PcapFile.Writer w = new PcapFile.Writer(out)) {
            int i = 0;
            while (i < count) {
                ts += 50 + rnd.nextInt(100);

                if (i == nextScan) {                           // a port-scan burst
                    int ports = 20 + rnd.nextInt(80);
                    for (int p = 1; p <= ports && i < count; p++, i++) {
                        ts += 100;
                        w.write(tcp(macA, macB, scanner, router, 40000, p, SYN, 0, rnd), ts);
                    }
                    nextScan += 5_000 + rnd.nextInt(10_000);
                    continue;
                }

                int client = ip(192, 168, 1, 2 + rnd.nextInt(49));
                int server = ip(34, rnd.nextInt(4), 0, 1 + rnd.nextInt(50));
                int r = rnd.nextInt(100);
                byte[] frame;
                if (r < 62) {                                  // TCP
                    int x = rnd.nextInt(100);
                    int flags = x < 4 ? SYN : x < 8 ? (SYN | ACK) : x < 13 ? (FIN | ACK)
                              : x < 45 ? (PSH | ACK) : ACK;
                    int payload = (flags & PSH) != 0 ? 100 + rnd.nextInt(1300) : 0;
                    boolean up = rnd.nextBoolean();
                    frame = up ? tcp(macA, macB, client, server, 50000 + rnd.nextInt(10000), 443, flags, payload, rnd)
                               : tcp(macB, macA, server, client, 443, 50000 + rnd.nextInt(10000), flags, payload, rnd);
                } else if (r < 84) {                           // UDP over IPv4 (DNS / QUIC-like)
                    boolean dns = rnd.nextBoolean();
                    frame = udp4(macA, macB, client, server, 40000 + rnd.nextInt(20000),
                                 dns ? 53 : 443, dns ? 30 + rnd.nextInt(60) : 1200, rnd);
                } else if (r < 90) {                           // UDP over IPv6
                    frame = udp6(macA, macB, rnd);
                } else if (r < 96) {                           // ICMP echo
                    frame = icmp(macA, macB, client, server, rnd);
                } else {                                       // ARP
                    frame = arp(macA, client, router);
                }
                w.write(frame, ts);
                i++;
            }
        }
    }

    // ---------- packet builders ----------

    private static int ip(int a, int b, int c, int d) { return (a << 24) | (b << 16) | (c << 8) | d; }

    private static void eth(ByteBuffer b, byte[] dst, byte[] src, int type) {
        b.put(dst).put(src).putShort((short) type);
    }

    private static void ipv4(ByteBuffer b, int totalLen, int proto, int src, int dst) {
        int start = b.position();
        b.put((byte) 0x45).put((byte) 0).putShort((short) totalLen)
         .putShort((short) 0).putShort((short) 0x4000)
         .put((byte) 64).put((byte) proto).putShort((short) 0)
         .putInt(src).putInt(dst);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((b.get(start + i) & 0xFF) << 8) | (b.get(start + i + 1) & 0xFF);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        b.putShort(start + 10, (short) ~sum);
    }

    private static void fill(ByteBuffer b, int n, Random rnd) {
        byte[] p = new byte[n];
        rnd.nextBytes(p);
        b.put(p);
    }

    private static byte[] tcp(byte[] dm, byte[] sm, int src, int dst, int sp, int dp,
                              int flags, int payload, Random rnd) {
        ByteBuffer b = ByteBuffer.allocate(14 + 20 + 20 + payload);
        eth(b, dm, sm, 0x0800);
        ipv4(b, 20 + 20 + payload, 6, src, dst);
        b.putShort((short) sp).putShort((short) dp).putInt(rnd.nextInt()).putInt(rnd.nextInt())
         .put((byte) 0x50).put((byte) flags).putShort((short) 65535).putShort((short) 0).putShort((short) 0);
        fill(b, payload, rnd);
        return b.array();
    }

    private static byte[] udp4(byte[] dm, byte[] sm, int src, int dst, int sp, int dp, int payload, Random rnd) {
        ByteBuffer b = ByteBuffer.allocate(14 + 20 + 8 + payload);
        eth(b, dm, sm, 0x0800);
        ipv4(b, 20 + 8 + payload, 17, src, dst);
        b.putShort((short) sp).putShort((short) dp).putShort((short) (8 + payload)).putShort((short) 0);
        fill(b, payload, rnd);
        return b.array();
    }

    private static byte[] udp6(byte[] dm, byte[] sm, Random rnd) {
        int payload = 40 + rnd.nextInt(100);
        ByteBuffer b = ByteBuffer.allocate(14 + 40 + 8 + payload);
        eth(b, dm, sm, 0x86DD);
        b.putInt(0x60000000).putShort((short) (8 + payload)).put((byte) 17).put((byte) 64);
        byte[] a = new byte[16], c = new byte[16];
        a[0] = (byte) 0xfe; a[1] = (byte) 0x80; a[15] = (byte) (1 + rnd.nextInt(30));
        c[0] = 0x20; c[1] = 0x01; c[15] = (byte) (1 + rnd.nextInt(30));
        b.put(a).put(c);
        b.putShort((short) 5353).putShort((short) 53).putShort((short) (8 + payload)).putShort((short) 0);
        fill(b, payload, rnd);
        return b.array();
    }

    private static byte[] icmp(byte[] dm, byte[] sm, int src, int dst, Random rnd) {
        ByteBuffer b = ByteBuffer.allocate(14 + 20 + 8 + 32);
        eth(b, dm, sm, 0x0800);
        ipv4(b, 20 + 8 + 32, 1, src, dst);
        b.put((byte) 8).put((byte) 0).putShort((short) 0).putShort((short) 1).putShort((short) rnd.nextInt(60000));
        fill(b, 32, rnd);
        return b.array();
    }

    private static byte[] arp(byte[] sm, int sip, int tip) {
        ByteBuffer b = ByteBuffer.allocate(14 + 28);
        eth(b, new byte[]{-1, -1, -1, -1, -1, -1}, sm, 0x0806);
        b.putShort((short) 1).putShort((short) 0x0800).put((byte) 6).put((byte) 4).putShort((short) 1)
         .put(sm).putInt(sip).put(new byte[6]).putInt(tip);
        return b.array();
    }
}
