package dip.fsd.engine;

import java.util.*;

/**
 * "One alert per site": rule-match alerts for the same source and the same rule (e.g. leetcode.com),
 * seen within one cooldown window of the first one, are folded into a single alert.
 *
 * A single page load touches several host names (leetcode.com, assets.leetcode.com, ...) over several
 * connections, and the browser may ask DNS first, so without this one visit gives a handful of alerts.
 * Only the three name-based rule alerts are grouped; scans, bursts, IP and port alerts are left alone.
 */
final class SiteGrouper {

    private SiteGrouper() { }

    static boolean groupable(Alert a) {
        return a.type() == Alert.Type.DOMAIN_BLOCKLIST || a.type() == Alert.Type.DOMAIN_WATCHLIST
                || a.type() == Alert.Type.BLOCKED_APP;
    }

    /** Same kind of alert, same source address, same rule text (which names the matched site or app). */
    static String key(Alert a) { return a.type() + "|" + a.srcIp() + "|" + a.rule(); }

    private static final class Group {
        final Alert first;
        final LinkedHashSet<String> names = new LinkedHashSet<>();
        int count;
        long lastTs;

        Group(Alert first) { this.first = first; add(first); }

        void add(Alert a) {
            count++;
            if (a.domain() != null) names.add(a.domain());
            lastTs = Math.max(lastTs, a.tsMillis());
        }

        Alert finish() {
            if (count == 1) return first;
            List<String> list = new ArrayList<>(names);
            String shown = String.join(", ", list.subList(0, Math.min(5, list.size())))
                    + (list.size() > 5 ? ", +" + (list.size() - 5) + " more" : "");
            long secs = Math.max(1, Math.round((lastTs - first.tsMillis()) / 1000.0));
            String detail = count + " matches across " + names.size() + " name" + (names.size() == 1 ? "" : "s")
                    + " in " + secs + " s: " + shown;
            return new Alert(first.tsMillis(), first.type(), first.severity(), first.srcIp(), first.dstIp(),
                    first.dstPort(), first.protocol(), first.domain(), first.rule(), detail);
        }
    }

    /** @param sorted alerts in Alert.ORDER; deterministic, so single-thread and multi-thread give the same result */
    static List<Alert> group(List<Alert> sorted, long windowMs) {
        List<Alert> out = new ArrayList<>();
        Map<String, Group> open = new HashMap<>();
        for (Alert a : sorted) {
            if (!groupable(a)) { out.add(a); continue; }
            String k = key(a);
            Group g = open.get(k);
            if (g != null && a.tsMillis() - g.first.tsMillis() < windowMs) { g.add(a); continue; }
            if (g != null) out.add(g.finish());
            open.put(k, new Group(a));
        }
        for (Group g : open.values()) out.add(g.finish());
        out.sort(Alert.ORDER);
        return out;
    }
}
