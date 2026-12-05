package dip.fsd.engine;

/**
 * Decides which worker gets a packet by hashing "source IP -> destination IP"
 * straight from the raw bytes (cheap: no full parse).
 *
 * Why: PortScanDetector keeps state per "src->dst". If every packet of the same
 * src->dst pair always lands on the SAME worker, that worker owns the state
 * exclusively -> no locks, and packets of one flow stay in order, so the
 * multi-threaded results are identical to the single-threaded ones.
 */
final class FlowRouter {

    private FlowRouter() { }

    /** @return shard 0..shards-1, or -1 if the frame has no IP header (ARP etc.). */
    static int shardOf(byte[] d, int shards) {
        if (d.length < 14) return -1;
        int off = 12;
        int type = ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
        if (type == 0x8100 && d.length >= 18) {              // one VLAN tag
            off += 4;
            type = ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
        }
        int ipStart = off + 2;
        int h = 17;
        if (type == 0x0800 && d.length >= ipStart + 20) {        // IPv4: src+dst = 8 bytes
            for (int i = ipStart + 12; i < ipStart + 20; i++) h = h * 31 + d[i];
        } else if (type == 0x86DD && d.length >= ipStart + 40) { // IPv6: src+dst = 32 bytes
            for (int i = ipStart + 8; i < ipStart + 40; i++) h = h * 31 + d[i];
        } else {
            return -1;
        }
        h ^= (h >>> 16);
        return Math.floorMod(h, shards);
    }
}
