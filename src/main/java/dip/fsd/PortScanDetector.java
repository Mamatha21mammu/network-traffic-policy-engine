package dip.fsd;

import java.util.*;

public class PortScanDetector {

    public enum Level { NORMAL, SUSPICIOUS, HIGH_RISK }

    private static final long WINDOW_MS = 10_000;
    private static final int SUSPICIOUS_THRESHOLD = 15;
    private static final int HIGH_RISK_THRESHOLD = 50;

    // "src->dst" -> (port -> last time seen)
    private final Map<String, Map<Integer, Long>> seen = new HashMap<>();

    public Level record(String src, String dst, int dstPort, long nowMs) {
        Map<Integer, Long> ports =
                seen.computeIfAbsent(src + "->" + dst, k -> new HashMap<>());
        ports.put(dstPort, nowMs);
        ports.values().removeIf(t -> nowMs - t > WINDOW_MS);
        return classify(ports.size());
    }

    public int distinctPorts(String src, String dst) {
        Map<Integer, Long> p = seen.get(src + "->" + dst);
        return p == null ? 0 : p.size();
    }

    private Level classify(int count) {
        if (count >= HIGH_RISK_THRESHOLD) return Level.HIGH_RISK;
        if (count >= SUSPICIOUS_THRESHOLD) return Level.SUSPICIOUS;
        return Level.NORMAL;
    }
}