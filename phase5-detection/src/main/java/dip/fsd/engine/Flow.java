package dip.fsd.engine;

/** One tracked connection (both directions share it). Owned by exactly one worker, so no locking. */
final class Flow {
    final String srcIp, dstIp;          // as seen in the FIRST packet: who started it and where it was going
    final int srcPort, dstPort;
    final int proto;                    // 6 TCP, 17 UDP, 1 ICMP
    final long firstTs;
    long lastTs;
    long packets, bytes;
    String label;                       // TCP, UDP, ICMP, DNS, then TLS or HTTP once a name is read
    String domain;                      // from SNI / Host
    String app;                         // from AppClassifier
    boolean fresh = true;               // true until the first packet has been through the start-of-flow checks

    Flow(String srcIp, int srcPort, String dstIp, int dstPort, int proto, long ts, String label) {
        this.srcIp = srcIp; this.srcPort = srcPort; this.dstIp = dstIp; this.dstPort = dstPort;
        this.proto = proto; this.firstTs = ts; this.lastTs = ts; this.label = label;
    }
}
