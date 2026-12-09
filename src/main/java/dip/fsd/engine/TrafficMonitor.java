package dip.fsd.engine;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * Basic traffic anomaly detection: packets and bytes per second (by packet time), shared by all workers
 * (sums commute, so the totals are identical however packets were split between threads).
 *
 * Consecutive spike seconds are ONE burst and raise ONE alert (at its first second).
 * A second is a SPIKE when it is far above the typical second: above median + k*sigma (a robust MAD-based
 * sigma), at least `ratio` times the median, and above an absolute floor so quiet links don't cry wolf.
 */
public final class TrafficMonitor {

    private final DetectionConfig cfg;
    private final ConcurrentHashMap<Long, LongAdder[]> buckets = new ConcurrentHashMap<>();
    private final Set<Long> reported = new HashSet<>();

    public TrafficMonitor(DetectionConfig cfg) { this.cfg = cfg; }

    public void record(long tsMillis, int bytes) {
        long sec = Math.floorDiv(tsMillis, 1000L);
        LongAdder[] b = buckets.get(sec);
        if (b == null) b = buckets.computeIfAbsent(sec, k -> new LongAdder[]{new LongAdder(), new LongAdder()});
        b[0].increment();
        b[1].add(bytes);
    }

    /**
     * @param includeLastSecond false while capturing (the newest second is still filling up), true at the end
     * @return spikes not reported before
     */
    public synchronized List<Alert> detect(boolean includeLastSecond) {
        List<Alert> out = new ArrayList<>();
        if (buckets.isEmpty()) return out;
        long min = Long.MAX_VALUE, max = Long.MIN_VALUE;
        for (long k : buckets.keySet()) { min = Math.min(min, k); max = Math.max(max, k); }
        long upper = includeLastSecond ? max : max - 1;
        if (upper < min) return out;

        List<Long> secs = new ArrayList<>();
        if (upper - min + 1 <= 86_400) { for (long s = min; s <= upper; s++) secs.add(s); }   // idle seconds count as zero
        else { for (long k : new TreeSet<>(buckets.keySet())) if (k <= upper) secs.add(k); }
        int n = secs.size();
        if (n < cfg.spikeMinBuckets) return out;

        long[] pk = new long[n], by = new long[n];
        for (int i = 0; i < n; i++) {
            LongAdder[] b = buckets.get(secs.get(i));
            pk[i] = b == null ? 0 : b[0].sum();
            by[i] = b == null ? 0 : b[1].sum();
        }
        double[] bp = baseline(pk), bb = baseline(by);

        for (int i = 0; i < n; i++) {
            long sec = secs.get(i);
            if (reported.contains(sec)) continue;
            boolean sp = spike(pk[i], bp, cfg.spikeMinPackets), sb = spike(by[i], bb, cfg.spikeMinBytes);
            if (!sp && !sb) continue;
            boolean continuation = reported.contains(sec - 1);       // the burst was already announced one second ago
            reported.add(sec);
            if (continuation) continue;
            String detail = String.format(Locale.ROOT, "%,d packets/s (typical %,.0f) and %,d bytes/s (typical %,.0f)",
                    pk[i], bp[0], by[i], bb[0]);
            out.add(new Alert(sec * 1000, Alert.Type.TRAFFIC_SPIKE, Alert.Severity.MEDIUM, "-", "-", 0, "-", null,
                    "Traffic burst far above the usual rate", "burst starts: " + detail));
        }
        return out;
    }

    private boolean spike(long x, double[] base, long floor) {
        return x >= floor && x >= cfg.spikeRatio * base[0] && x > base[0] + cfg.spikeMadFactor * base[1];
    }

    /** @return {median, sigma} where sigma = 1.4826 * MAD, never below 10% of the median or 1. */
    private static double[] baseline(long[] v) {
        double med = median(v);
        long[] dev = new long[v.length];
        for (int i = 0; i < v.length; i++) dev[i] = Math.abs(v[i] - Math.round(med));
        double mad = median(dev);
        return new double[]{med, Math.max(Math.max(1.4826 * mad, 0.1 * med), 1.0)};
    }

    private static double median(long[] v) {
        long[] s = v.clone();
        Arrays.sort(s);
        int n = s.length;
        return n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2.0;
    }
}
