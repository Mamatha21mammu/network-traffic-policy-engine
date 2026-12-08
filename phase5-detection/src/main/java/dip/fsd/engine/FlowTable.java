package dip.fsd.engine;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Per-worker table of connections, keyed by an order-independent 5-tuple so both directions land on one Flow.
 *
 * Time is the PACKET's timestamp, never the wall clock, so replaying a file gives the same answer every time:
 *  - a packet arriving more than idleMs after the flow's last packet starts a NEW flow (the old one is closed out);
 *  - sweep() only reclaims memory, it never changes results.
 * Closed-out flows add their totals to Stats exactly once (flows, bytes per application).
 */
final class FlowTable {

    private record Key(String loIp, int loPort, String hiIp, int hiPort, int proto) { }

    private final Map<Key, Flow> flows = new HashMap<>();
    private final long idleMs;
    private final Stats stats;
    private int sinceSweep;

    FlowTable(long idleMs, Stats stats) { this.idleMs = idleMs; this.stats = stats; }

    Flow touch(String srcIp, int srcPort, String dstIp, int dstPort, int proto, long ts, int len) {
        int c = srcIp.compareTo(dstIp);
        if (c == 0) c = Integer.compare(srcPort, dstPort);
        Key key = c <= 0 ? new Key(srcIp, srcPort, dstIp, dstPort, proto)
                         : new Key(dstIp, dstPort, srcIp, srcPort, proto);

        Flow f = flows.get(key);
        if (f != null && ts - f.lastTs > idleMs) {          // gone quiet: that connection is over
            close(f);
            f = null;
        }
        if (f == null) {
            String label = proto == 6 ? "TCP" : proto == 17 ? (dstPort == 53 ? "DNS" : "UDP") : "ICMP";
            f = new Flow(srcIp, srcPort, dstIp, dstPort, proto, ts, label);
            flows.put(key, f);
        }
        if (ts > f.lastTs) f.lastTs = ts;
        f.packets++;
        f.bytes += len;

        if (++sinceSweep >= 20_000) { sweep(ts); sinceSweep = 0; }
        return f;
    }

    private void sweep(long now) {
        for (Iterator<Flow> it = flows.values().iterator(); it.hasNext(); ) {
            Flow f = it.next();
            if (now - f.lastTs > idleMs) { close(f); it.remove(); }
        }
    }

    /** Call once at the end of a run so still-open flows are counted too. */
    void closeAll() {
        for (Flow f : flows.values()) close(f);
        flows.clear();
    }

    int size() { return flows.size(); }

    private void close(Flow f) {
        stats.flowsSeen++;
        if (f.domain != null) stats.flowsClassified++;
        String app = f.app != null ? f.app
                : f.domain != null ? "Other " + f.label
                : (f.label.equals("DNS") || f.label.equals("ICMP")) ? f.label
                : "Unclassified " + f.label;
        Stats.AppCount a = stats.app(app);
        a.flows++; a.packets += f.packets; a.bytes += f.bytes;
    }
}
