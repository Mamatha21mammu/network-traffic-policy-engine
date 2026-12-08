package dip.fsd.engine;

/**
 * Decides which worker gets a packet, using only the two IP addresses read straight from the raw bytes.
 *
 * The hash is SYMMETRIC: A->B and B->A give the same worker. So a request and its reply, and every
 * packet of a connection, always meet in the same worker, which can therefore keep its own flow table,
 * its own port-scan state and its own dedupe state with no locks, and still match the single-thread results.
 *
 * (The two address hashes are ADDED, which doesn't care about order, and then mixed so that
 * "hash % workers" does not just look at one weak bit.)
 */
final class FlowRouter {

    private FlowRouter() { }

    /** @return worker 0..shards-1, or -1 if the frame has no IP header (ARP etc.). */
    static int shardOf(byte[] d, int shards) {
        if (d.length < 14) return -1;
        int off = 12;
        int type = ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
        if (type == 0x8100 && d.length >= 18) {              // one VLAN tag
            off += 4;
            type = ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
        }
        int ip = off + 2;
        long a, b;
        if (type == 0x0800 && d.length >= ip + 20) {         // IPv4: src at +12, dst at +16
            a = fnv(d, ip + 12, 4);
            b = fnv(d, ip + 16, 4);
        } else if (type == 0x86DD && d.length >= ip + 40) {  // IPv6: src at +8, dst at +24
            a = fnv(d, ip + 8, 16);
            b = fnv(d, ip + 24, 16);
        } else {
            return -1;
        }
        return (int) Math.floorMod(mix(a + b), (long) shards);
    }

    private static long fnv(byte[] d, int off, int len) {
        long h = 0xcbf29ce484222325L;
        for (int i = off; i < off + len; i++) { h ^= (d[i] & 0xFF); h *= 0x100000001b3L; }
        return h;
    }

    private static long mix(long z) {
        z = (z ^ (z >>> 33)) * 0xff51afd7ed558ccdL;
        z = (z ^ (z >>> 33)) * 0xc4ceb9fe1a85ec53L;
        return z ^ (z >>> 33);
    }
}
