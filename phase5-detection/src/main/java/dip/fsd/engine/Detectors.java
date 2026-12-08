package dip.fsd.engine;

import java.util.*;

/** Small per-worker helpers for alert de-duplication and the extra detection rules. */
final class Detectors {

    private Detectors() { }

    /** "Raise this alert at most once per cooldown." Uses packet time, so it is repeatable. */
    static final class Deduper {
        private final Map<String, Long> last = new HashMap<>();
        private final long cooldownMs;
        Deduper(long cooldownMs) { this.cooldownMs = cooldownMs; }

        boolean allow(String key, long ts) {
            Long prev = last.get(key);
            if (prev != null && ts - prev < cooldownMs) return false;
            last.put(key, ts);
            if (last.size() > 200_000) last.values().removeIf(t -> ts - t >= cooldownMs);
            return true;
        }
    }

    /** Counts connection attempts (SYNs) per "source>destination:port" inside a sliding window. */
    static final class RepeatCounter {
        private static final int CAP = 10_000;
        private final Map<String, ArrayDeque<Long>> hits = new HashMap<>();
        private final long windowMs;
        private int sincePurge;
        RepeatCounter(long windowMs) { this.windowMs = windowMs; }

        int record(String key, long ts) {
            ArrayDeque<Long> q = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
            q.addLast(ts);
            while (!q.isEmpty() && ts - q.peekFirst() > windowMs) q.pollFirst();
            while (q.size() > CAP) q.pollFirst();
            if (++sincePurge >= 50_000) {
                sincePurge = 0;
                hits.values().removeIf(d -> d.isEmpty() || ts - d.peekLast() > windowMs);
            }
            return q.size();
        }
    }

    /** Spots long, random-looking names (generated domains, data smuggled out inside DNS names). */
    static final class DomainHeuristics {
        static String reason(String domain, DetectionConfig cfg) {
            if (domain.length() >= cfg.longNameLen) return "very long name (" + domain.length() + " characters)";
            String[] labels = domain.split("\\.");
            for (int i = 0; i < labels.length - 1; i++) {          // the last label is the TLD
                String l = labels[i];
                if (l.length() >= cfg.suspiciousLabelLen && entropy(l) >= cfg.suspiciousEntropy)
                    return "random-looking name part '" + (l.length() > 30 ? l.substring(0, 27) + "..." : l) + "'";
            }
            return null;
        }

        static double entropy(String s) {
            int[] freq = new int[128];
            int n = 0;
            for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (c < 128) { freq[c]++; n++; } }
            if (n == 0) return 0;
            double h = 0;
            for (int f : freq) if (f > 0) { double p = (double) f / n; h -= p * (Math.log(p) / Math.log(2)); }
            return h;
        }
    }
}
