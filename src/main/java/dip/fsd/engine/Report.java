package dip.fsd.engine;

import java.util.*;

/** Console report for one finished run. */
public final class Report {

    private Report() { }

    public static void print(Result r, int topDomains, int alertBlocks) {
        Stats s = r.stats();
        String bar = "=".repeat(70);
        System.out.println();
        System.out.println(bar);
        System.out.println(" DPI REPORT  (" + r.label() + ", " + r.workers() + " worker" + (r.workers() == 1 ? "" : "s") + ")");
        System.out.println(bar);
        System.out.println(fmt(" Packets captured : %,d", r.captured()));
        System.out.println(fmt(" Packets analysed : %,d   (malformed: %,d)", s.processed, s.malformed));
        System.out.println(fmt(" Packets dropped  : %,d   (%.2f%%)", r.dropped(),
                r.captured() == 0 ? 0.0 : 100.0 * r.dropped() / r.captured()));
        System.out.println(fmt(" Traffic          : %,d bytes", s.bytes));
        System.out.println(fmt(" Time             : %.2f s   (%,.0f packets/s)", r.nanos() / 1e9, r.packetsPerSec()));
        System.out.println(fmt(" IPv4 / IPv6 / ARP: %,d / %,d / %,d", s.ipv4, s.ipv6, s.arp));
        System.out.println(fmt(" TCP / UDP / ICMP : %,d / %,d / %,d", s.tcp, s.udp, s.icmp));
        System.out.println(fmt(" DNS queries      : %,d    TLS hellos: %,d (SNI read: %,d)    HTTP requests: %,d",
                s.dnsQueries, s.tlsClientHello, s.tlsSni, s.httpHost));
        System.out.println(fmt(" Flows            : %,d   (named by SNI/Host: %,d)", s.flowsSeen, s.flowsClassified));

        // ---- applications ----
        System.out.println("\n--- Applications (by traffic volume) ---");
        List<Map.Entry<String, Stats.AppCount>> apps = new ArrayList<>(s.apps.entrySet());
        apps.sort((a, b) -> Long.compare(b.getValue().bytes, a.getValue().bytes));
        long totalBytes = 0;
        for (Map.Entry<String, Stats.AppCount> e : apps) totalBytes += e.getValue().bytes;
        System.out.printf("%-26s %9s %11s %14s %7s%n", "Application", "Flows", "Packets", "Bytes", "Share");
        for (Map.Entry<String, Stats.AppCount> e : apps) {
            Stats.AppCount a = e.getValue();
            System.out.println(fmt("%-26s %,9d %,11d %,14d %6.1f%%", e.getKey(), a.flows, a.packets, a.bytes,
                    totalBytes == 0 ? 0.0 : 100.0 * a.bytes / totalBytes));
        }

        // ---- domains ----
        System.out.println("\n--- Top domains ---");
        s.printDomains(topDomains);

        // ---- alerts ----
        System.out.println("\n--- Alerts (monitor-only: traffic is reported, never blocked) ---");
        if (s.totalAlerts() == 0) {
            System.out.println("None.");
        } else {
            long flagged = 0, detected = 0;
            for (Map.Entry<String, Long> e : s.alertsByType.entrySet()) {
                if (Alert.Type.valueOf(e.getKey()).ruleBased()) flagged += e.getValue(); else detected += e.getValue();
            }
            System.out.println(fmt("  %-9s %,6d   matched a rule from your rules file", Alert.FLAGGED, flagged));
            System.out.println(fmt("  %-9s %,6d   found by a built-in detector", Alert.DETECTED, detected));
            System.out.println();
            for (Map.Entry<String, Long> e : s.alertsByType.entrySet()) System.out.println(fmt("  %-22s %,d", e.getKey(), e.getValue()));
            System.out.println(fmt("  %-22s %,d  (identical alerts within the cooldown are counted here, not repeated)",
                    "duplicates suppressed", s.alertsSuppressed));
            System.out.println(fmt("  %-22s %,d  (further matches of the same site from the same source, folded into one alert)",
                    "grouped by site", s.alertsGrouped));
            if (alertBlocks < 0) {
                List<Alert> sites = new ArrayList<>();
                for (Alert a : s.sortedAlerts()) if (SiteGrouper.groupable(a)) sites.add(a);
                if (!sites.isEmpty()) {
                    System.out.println("\nSites that matched your rules (one line per site and source):");
                    for (int i = 0; i < Math.min(sites.size(), 20); i++) {
                        Alert a = sites.get(i);
                        System.out.println(fmt("  %s  %-6s %-16s %s", a.time().substring(11, 19), a.severity(), a.srcIp(), a.rule()));
                        if (a.detail() != null) System.out.println("            " + a.detail());
                    }
                    if (sites.size() > 20) System.out.println("  ... " + (sites.size() - 20) + " more");
                }
                System.out.println("\n(each alert was printed above, as it happened; matches for a site already shown are folded together)");
                System.out.println(bar);
                return;
            }
            List<Alert> list = s.sortedAlerts();
            int shown = Math.min(alertBlocks, list.size());
            if (shown > 0) System.out.println();
            for (int i = 0; i < shown; i++) System.out.println(list.get(i).format());
            if (list.size() > shown) {
                System.out.println("... " + (list.size() - shown) + " more alerts not shown (use --show N, or --alerts file.csv for all of them)");
            }
        }
        System.out.println(bar);
    }

    private static String fmt(String f, Object... a) { return String.format(Locale.ROOT, f, a); }
}
