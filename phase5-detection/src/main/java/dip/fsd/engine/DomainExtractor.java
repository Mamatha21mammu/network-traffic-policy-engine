package dip.fsd.engine;

/**
 * Pulls site names out of packet payloads. All methods are pure (no state), so they are
 * safe to call from any thread, and every read is bounds-checked: garbage in -> null out.
 *
 *   dnsQuery  : the name being asked for in a DNS question (UDP port 53)
 *   sni       : Server Name Indication inside a TLS ClientHello (first HTTPS packet)
 *   httpHost  : the Host header of a plain-HTTP request
 *
 * Known limits (5.1): a ClientHello split over several TCP segments is not reassembled,
 * so its SNI is only found if it sits inside the first segment; encrypted DNS (DoH),
 * Encrypted Client Hello and QUIC are invisible here.
 */
public final class DomainExtractor {

    private DomainExtractor() { }

    // ---------------- DNS ----------------

    /** A DNS question: the name asked for and the record type (1 = A, 28 = AAAA, 65 = HTTPS ...). */
    public record DnsQuestion(String name, int type) { }

    /** @return the queried name if this is a standard DNS *query*, else null (responses are ignored). */
    public static String dnsQuery(byte[] p) {
        DnsQuestion q = dnsQuestion(p);
        return q == null ? null : q.name();
    }

    /** @return the first question of a standard DNS query, or null. */
    public static DnsQuestion dnsQuestion(byte[] p) {
        if (p == null || p.length < 17) return null;
        int flags = u16(p, 2);
        if ((flags & 0xF800) != 0) return null;              // QR=1 (response) or non-standard opcode
        int qd = u16(p, 4);
        if (qd < 1 || qd > 4) return null;

        StringBuilder sb = new StringBuilder();
        int pos = 12;
        while (true) {
            if (pos >= p.length) return null;
            int len = p[pos] & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) != 0 || pos + 1 + len > p.length) return null;   // pointers never appear in a question
            if (sb.length() > 0) sb.append('.');
            String label = clean(p, pos + 1, len);
            if (label == null) return null;
            sb.append(label);
            pos += 1 + len;
            if (sb.length() > 253) return null;
        }
        if (sb.length() == 0) return null;
        int type = pos + 3 <= p.length ? u16(p, pos + 1) : 0;                 // QTYPE follows the terminating zero
        return new DnsQuestion(sb.toString(), type);
    }

    // ---------------- TLS ----------------

    /** True if the bytes look like the start of a TLS handshake record carrying a ClientHello. */
    public static boolean isClientHello(byte[] p) {
        return p != null && p.length >= 6
                && p[0] == 0x16 && p[1] == 0x03 && p[2] >= 0x01 && p[2] <= 0x04
                && p[5] == 0x01;
    }

    /** @return the SNI host name, or null if absent / not inside this segment. */
    public static String sni(byte[] p) {
        if (!isClientHello(p)) return null;
        int n = p.length;
        int pos = 5 + 4 + 2 + 32;                            // record hdr, handshake hdr, version, random
        if (pos + 1 > n) return null;
        pos += 1 + (p[pos] & 0xFF);                          // session id
        if (pos + 2 > n) return null;
        pos += 2 + u16(p, pos);                              // cipher suites
        if (pos + 1 > n) return null;
        pos += 1 + (p[pos] & 0xFF);                          // compression methods
        if (pos + 2 > n) return null;
        int extLen = u16(p, pos);
        pos += 2;
        int end = Math.min(n, pos + extLen);

        while (pos + 4 <= end) {
            int type = u16(p, pos);
            int len = u16(p, pos + 2);
            pos += 4;
            if (type == 0x0000) {                            // server_name extension
                int q = pos + 2;                             // skip server-name-list length
                if (q + 3 > n || p[q] != 0) return null;     // 0 = host_name
                int nameLen = u16(p, q + 1);
                q += 3;
                if (q + nameLen > n) return null;
                return clean(p, q, nameLen);
            }
            pos += len;
        }
        return null;
    }

    // ---------------- HTTP ----------------

    private static final String[] METHODS = {"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC", "CONN"};

    /** @return the Host header (port stripped) of a plain HTTP request, else null. */
    public static String httpHost(byte[] p) {
        if (p == null || p.length < 16) return null;
        boolean method = false;
        for (String m : METHODS) {
            if (p[0] == m.charAt(0) && p[1] == m.charAt(1) && p[2] == m.charAt(2) && p[3] == m.charAt(3)) { method = true; break; }
        }
        if (!method) return null;

        int limit = Math.min(p.length, 2048);
        for (int i = 0; i + 6 < limit; i++) {
            if (p[i] == '\n' && (p[i + 1] | 0x20) == 'h' && (p[i + 2] | 0x20) == 'o'
                    && (p[i + 3] | 0x20) == 's' && (p[i + 4] | 0x20) == 't' && p[i + 5] == ':') {
                int s = i + 6;
                while (s < limit && (p[s] == ' ' || p[s] == '\t')) s++;
                int e = s;
                while (e < limit && p[e] != '\r' && p[e] != '\n') e++;
                while (e > s && p[e - 1] == ' ') e--;
                for (int k = s; k < e; k++) if (p[k] == ':') { e = k; break; }   // strip :port
                return clean(p, s, e - s);
            }
        }
        return null;
    }

    // ---------------- helpers ----------------

    private static int u16(byte[] p, int i) { return ((p[i] & 0xFF) << 8) | (p[i + 1] & 0xFF); }

    /** Lower-cases and validates a host name; null if it contains anything a host name can't. */
    static String clean(byte[] p, int off, int len) {
        while (len > 0 && p[off + len - 1] == '.') len--;
        if (len <= 0 || len > 253) return null;
        char[] c = new char[len];
        for (int i = 0; i < len; i++) {
            int b = p[off + i] & 0xFF;
            if (b >= 'A' && b <= 'Z') b += 32;
            boolean ok = (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.';
            if (!ok) return null;
            c[i] = (char) b;
        }
        return new String(c);
    }
}
