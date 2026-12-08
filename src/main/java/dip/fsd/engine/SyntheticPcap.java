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

    /** Names used when generating DNS / TLS / HTTP traffic (".test" is reserved, nothing real). */
    private static final String[] DOMAINS = {
            "www.youtube.com", "www.google.com", "github.com", "en.wikipedia.org", "cdn.example.com",
            "api.openai.com", "mail.google.com", "i.ytimg.com", "fonts.gstatic.com", "www.instagram.com",
            "stackoverflow.com", "login.microsoftonline.com", "static.example.org", "news.example.net",
            "suspicious-example.test", "adult-example.test", "tracker.ads-example.test", "update.example.io"};

    public static void generate(int count, Path out, long seed) throws IOException {
        generate(count, out, seed, false);
    }

    public static void generate(int count, Path out, long seed, boolean domains) throws IOException {
        Random rnd = new Random(seed);
        Random rnd2 = new Random(seed + 1);          // only used when domains == true, so the default file never changes
        long ts = 1_700_000_000_000_000L;                      // microseconds
        byte[] macA = {0x02, 0, 0, 0, 0, 1}, macB = {0x02, 0, 0, 0, 0, 2};
        int scanner = ip(192, 168, 1, 66), router = ip(192, 168, 1, 1);
        int nextScan = 5_000;
        // --domains mode only: a slower baseline (about 1,000 packets/s) so a burst stands out, plus planted events
        int spikeStart = (int) (count * 0.6), spikeEnd = spikeStart + Math.min(15_000, count / 10);
        int repeatAt = (int) (count * 0.3);
        boolean repeatDone = false;
        int nextExtra = 2_000;

        try (PcapFile.Writer w = new PcapFile.Writer(out)) {
            int i = 0;
            while (i < count) {
                int jitter = rnd.nextInt(100);
                ts += domains ? (i >= spikeStart && i < spikeEnd ? 40 : 800 + jitter * 4L) : 50 + jitter;

                if (i == nextScan) {                           // a port-scan burst
                    int ports = 20 + rnd.nextInt(80);
                    for (int p = 1; p <= ports && i < count; p++, i++) {
                        ts += 100;
                        w.write(tcp(macA, macB, scanner, router, 40000, p, SYN, 0, rnd), ts);
                    }
                    nextScan += 5_000 + rnd.nextInt(10_000);
                    continue;
                }

                if (domains && !repeatDone && i >= repeatAt && i + 60 <= count) {     // 60 connection attempts to one SSH port
                    repeatDone = true;
                    int brute = ip(192, 168, 1, 77), target = ip(34, 9, 9, 9);
                    for (int k = 0; k < 60; k++, i++) {
                        ts += 50_000;
                        w.write(tcp(macA, macB, brute, target, 41000 + k, 22, SYN, 0, rnd2), ts);
                    }
                    continue;
                }
                if (domains && i >= nextExtra && i + 4 <= count) {                    // a generated-looking name, telnet, a listed IP
                    nextExtra += 3_000 + rnd2.nextInt(2_000);
                    int cl = ip(192, 168, 1, 2 + rnd2.nextInt(49));
                    String dga = randomLabel(rnd2, 26) + ".dga-example.test";
                    w.write(withPayload(macA, macB, cl, ip(192, 168, 1, 1), 17, 40000 + rnd2.nextInt(20000), 53, 0, dnsQuery(dga, rnd2)), ts);
                    ts += 300;
                    w.write(withPayload(macA, macB, cl, ip(34, 1, 0, 5), 6, 50000 + rnd2.nextInt(10000), 443, PSH | ACK, clientHello(dga, rnd2)), ts);
                    ts += 300;
                    w.write(tcp(macA, macB, cl, ip(34, 1, 0, 6), 51000 + rnd2.nextInt(1000), 23, SYN, 0, rnd2), ts);
                    ts += 300;
                    w.write(tcp(macA, macB, cl, ip(203, 0, 113, 7), 52000 + rnd2.nextInt(1000), 443, SYN, 0, rnd2), ts);
                    i += 4;
                    continue;
                }

                int client = ip(192, 168, 1, 2 + rnd.nextInt(49));
                int server = ip(34, rnd.nextInt(4), 0, 1 + rnd.nextInt(50));
                int r = rnd.nextInt(100);
                byte[] frame = domains ? domainPacket(rnd2, macA, macB, client, server) : null;
                if (frame != null) {
                    // DNS / TLS / HTTP packet already built
                } else if (r < 62) {                           // TCP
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

    // ---------- domain traffic (only when domains == true) ----------

    private static String randomLabel(Random r2, int len) {
        String chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        StringBuilder sb = new StringBuilder();
        for (int k = 0; k < len; k++) sb.append(chars.charAt(r2.nextInt(chars.length())));
        return sb.toString();
    }

    private static byte[] domainPacket(Random r2, byte[] macA, byte[] macB, int client, int server) {
        int x = r2.nextInt(100);
        if (x >= 18) return null;                                  // 82% stays ordinary traffic
        String domain = DOMAINS[(int) (Math.abs(r2.nextGaussian()) * 4) % DOMAINS.length];
        if (x < 7)  return withPayload(macA, macB, client, server, 17, 40000 + r2.nextInt(20000), 53, 0x00, dnsQuery(domain, r2));
        if (x < 15) return withPayload(macA, macB, client, server, 6, 50000 + r2.nextInt(10000), 443, PSH | ACK, clientHello(domain, r2));
        return withPayload(macA, macB, client, server, 6, 50000 + r2.nextInt(10000), 80, PSH | ACK,
                ("GET /index.html HTTP/1.1\r\nHost: " + domain + "\r\nUser-Agent: demo\r\nAccept: */*\r\n\r\n").getBytes());
    }

    private static byte[] withPayload(byte[] dm, byte[] sm, int src, int dst, int proto, int sp, int dp, int flags, byte[] pl) {
        int l4 = proto == 6 ? 20 : 8;
        ByteBuffer b = ByteBuffer.allocate(14 + 20 + l4 + pl.length);
        eth(b, dm, sm, 0x0800);
        ipv4(b, 20 + l4 + pl.length, proto, src, dst);
        if (proto == 6) {
            b.putShort((short) sp).putShort((short) dp).putInt(1000).putInt(2000)
             .put((byte) 0x50).put((byte) flags).putShort((short) 65535).putShort((short) 0).putShort((short) 0);
        } else {
            b.putShort((short) sp).putShort((short) dp).putShort((short) (8 + pl.length)).putShort((short) 0);
        }
        b.put(pl);
        return b.array();
    }

    private static byte[] dnsQuery(String name, Random r2) {
        ByteBuffer b = ByteBuffer.allocate(12 + name.length() + 2 + 4);
        b.putShort((short) r2.nextInt(65536)).putShort((short) 0x0100).putShort((short) 1)
         .putShort((short) 0).putShort((short) 0).putShort((short) 0);
        for (String label : name.split("\\.")) { b.put((byte) label.length()); b.put(label.getBytes()); }
        b.put((byte) 0).putShort((short) 1).putShort((short) 1);            // type A, class IN
        return b.array();
    }

    /** A minimal but well-formed TLS 1.3-style ClientHello carrying an SNI extension. */
    private static byte[] clientHello(String host, Random r2) {
        byte[] h = host.getBytes();
        int sniExt = 2 + 1 + 2 + h.length;                                  // list len + type + name len + name
        int exts = (4 + sniExt) + 7;                                        // sni ext + supported_versions ext
        int body = 2 + 32 + 1 + 32 + 2 + 4 + 2 + 2 + exts;                  // version..extensions (compression = 2 bytes: len+null)
        ByteBuffer b = ByteBuffer.allocate(5 + 4 + body);
        b.put((byte) 0x16).put((byte) 3).put((byte) 1).putShort((short) (4 + body));
        b.put((byte) 1).put((byte) 0).putShort((short) body);
        b.putShort((short) 0x0303);
        byte[] random = new byte[32]; r2.nextBytes(random); b.put(random);
        b.put((byte) 32); byte[] sid = new byte[32]; r2.nextBytes(sid); b.put(sid);
        b.putShort((short) 4).putShort((short) 0x1301).putShort((short) 0x1302);
        b.put((byte) 1).put((byte) 0);
        b.putShort((short) exts);
        b.putShort((short) 0).putShort((short) sniExt).putShort((short) (sniExt - 2))
         .put((byte) 0).putShort((short) h.length).put(h);
        b.putShort((short) 0x002b).putShort((short) 3).put((byte) 2).putShort((short) 0x0304);
        return b.array();
    }

    // ---------- packet builders ----------

    static int ip(int a, int b, int c, int d) { return (a << 24) | (b << 16) | (c << 8) | d; }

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

    static byte[] tcp(byte[] dm, byte[] sm, int src, int dst, int sp, int dp,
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
