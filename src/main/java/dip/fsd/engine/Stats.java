package dip.fsd.engine;

import java.util.*;

/**
 * Plain counters. NOT thread-safe on purpose: every worker owns its own Stats,
 * and the results are merged once at the end (no locks, no contention).
 */
public final class Stats {

    /** How many times one domain was seen, split by where we read it from. */
    public static final class DomainCount {
        public long dns, tls, http;
        public long total() { return dns + tls + http; }
        boolean same(DomainCount o) { return dns == o.dns && tls == o.tls && http == o.http; }
    }

    /** Traffic attributed to one application (or "Unclassified TCP" etc.). */
    public static final class AppCount {
        public long flows, packets, bytes;
        boolean same(AppCount o) { return flows == o.flows && packets == o.packets && bytes == o.bytes; }
    }

    /** Alert details kept in memory per Stats object; the per-type COUNTS are always exact. */
    public static final int ALERT_LOG_CAP = 200_000;

    public long processed, malformed, bytes;
    public long ipv4, ipv6, arp, tcp, udp, icmp;
    public long alerts;                                   // raw port-scan hits (before de-duplication), as in earlier phases
    public long dnsQueries, tlsClientHello, tlsSni, httpHost;
    public long flowsSeen, flowsClassified;
    public long alertsSuppressed, alertsGrouped, alertLogOverflow;
    public final HashMap<String, DomainCount> domains = new HashMap<>();
    public final TreeMap<String, AppCount> apps = new TreeMap<>();
    public final TreeMap<String, Long> alertsByType = new TreeMap<>();
    public final ArrayList<Alert> alertLog = new ArrayList<>();

    public DomainCount domain(String name) { return domains.computeIfAbsent(name, k -> new DomainCount()); }
    public AppCount app(String name) { return apps.computeIfAbsent(name, k -> new AppCount()); }

    public void addAlert(Alert a) {
        alertsByType.merge(a.type().name(), 1L, Long::sum);
        if (alertLog.size() < ALERT_LOG_CAP) alertLog.add(a); else alertLogOverflow++;
    }

    /** Folds name-based rule alerts into one alert per site (see SiteGrouper). Called once, after all workers are merged. */
    public void regroupSites(long windowMs) {
        if (alertLogOverflow > 0) return;                  // the list is incomplete: keep exact per-match counts instead
        List<Alert> sorted = sortedAlerts();
        List<Alert> grouped = SiteGrouper.group(sorted, windowMs);
        alertsGrouped += sorted.size() - grouped.size();
        alertLog.clear();
        alertLog.addAll(grouped);
        alertsByType.clear();
        for (Alert a : grouped) alertsByType.merge(a.type().name(), 1L, Long::sum);
    }

    public long totalAlerts() {
        long n = 0;
        for (long v : alertsByType.values()) n += v;
        return n;
    }

    public List<Alert> sortedAlerts() {
        List<Alert> l = new ArrayList<>(alertLog);
        l.sort(Alert.ORDER);
        return l;
    }

    public void merge(Stats o) {
        processed += o.processed; malformed += o.malformed; bytes += o.bytes;
        ipv4 += o.ipv4; ipv6 += o.ipv6; arp += o.arp;
        tcp += o.tcp; udp += o.udp; icmp += o.icmp; alerts += o.alerts;
        dnsQueries += o.dnsQueries; tlsClientHello += o.tlsClientHello;
        tlsSni += o.tlsSni; httpHost += o.httpHost;
        flowsSeen += o.flowsSeen; flowsClassified += o.flowsClassified;
        alertsSuppressed += o.alertsSuppressed; alertsGrouped += o.alertsGrouped; alertLogOverflow += o.alertLogOverflow;
        for (Map.Entry<String, DomainCount> e : o.domains.entrySet()) {
            DomainCount d = domain(e.getKey());
            d.dns += e.getValue().dns; d.tls += e.getValue().tls; d.http += e.getValue().http;
        }
        for (Map.Entry<String, AppCount> e : o.apps.entrySet()) {
            AppCount a = app(e.getKey());
            a.flows += e.getValue().flows; a.packets += e.getValue().packets; a.bytes += e.getValue().bytes;
        }
        for (Map.Entry<String, Long> e : o.alertsByType.entrySet()) alertsByType.merge(e.getKey(), e.getValue(), Long::sum);
        for (Alert a : o.alertLog) {
            if (alertLog.size() < ALERT_LOG_CAP) alertLog.add(a); else alertLogOverflow++;
        }
    }

    /** Names of everything that differs from another Stats (empty = identical). Used to prove multi == single. */
    public List<String> diff(Stats o) {
        List<String> d = new ArrayList<>();
        cmp(d, "packets", processed, o.processed); cmp(d, "malformed", malformed, o.malformed);
        cmp(d, "bytes", bytes, o.bytes); cmp(d, "ipv4", ipv4, o.ipv4); cmp(d, "ipv6", ipv6, o.ipv6);
        cmp(d, "arp", arp, o.arp); cmp(d, "tcp", tcp, o.tcp); cmp(d, "udp", udp, o.udp); cmp(d, "icmp", icmp, o.icmp);
        cmp(d, "port-scan hits", alerts, o.alerts); cmp(d, "dns queries", dnsQueries, o.dnsQueries);
        cmp(d, "tls hellos", tlsClientHello, o.tlsClientHello); cmp(d, "tls sni", tlsSni, o.tlsSni);
        cmp(d, "http hosts", httpHost, o.httpHost); cmp(d, "flows", flowsSeen, o.flowsSeen);
        cmp(d, "flows classified", flowsClassified, o.flowsClassified);
        cmp(d, "alerts suppressed", alertsSuppressed, o.alertsSuppressed);
        cmp(d, "alerts grouped", alertsGrouped, o.alertsGrouped);

        if (domains.size() != o.domains.size()) d.add("domain list size");
        else for (Map.Entry<String, DomainCount> e : domains.entrySet()) {
            DomainCount x = o.domains.get(e.getKey());
            if (x == null || !x.same(e.getValue())) { d.add("domain counts"); break; }
        }
        if (apps.size() != o.apps.size()) d.add("application list");
        else for (Map.Entry<String, AppCount> e : apps.entrySet()) {
            AppCount x = o.apps.get(e.getKey());
            if (x == null || !x.same(e.getValue())) { d.add("application totals"); break; }
        }
        if (!alertsByType.equals(o.alertsByType)) d.add("alert counts by type");
        if (alertLogOverflow == 0 && o.alertLogOverflow == 0) {
            List<String> a = new ArrayList<>(), b = new ArrayList<>();
            for (Alert x : sortedAlerts()) a.add(x.signature());
            for (Alert x : o.sortedAlerts()) b.add(x.signature());
            if (!a.equals(b)) d.add("alert details");
        }
        return d;
    }

    private static void cmp(List<String> d, String name, long a, long b) { if (a != b) d.add(name); }

    public boolean sameCountsAs(Stats o) { return diff(o).isEmpty(); }

    public void print() {
        System.out.println("  Packets processed : " + processed + " (malformed: " + malformed + ")");
        System.out.println("  Bytes             : " + bytes);
        System.out.println("  IPv4 / IPv6 / ARP : " + ipv4 + " / " + ipv6 + " / " + arp);
        System.out.println("  TCP / UDP / ICMP  : " + tcp + " / " + udp + " / " + icmp);
        System.out.println("  Port-scan hits    : " + alerts);
        System.out.println("  DNS queries       : " + dnsQueries);
        System.out.println("  TLS ClientHello   : " + tlsClientHello + " (SNI read: " + tlsSni + ")");
        System.out.println("  HTTP Host headers : " + httpHost);
        System.out.println("  Unique domains    : " + domains.size());
        System.out.println("  Flows             : " + flowsSeen + " (named: " + flowsClassified + ")");
        System.out.println("  Alerts raised     : " + totalAlerts() + " (suppressed duplicates: " + alertsSuppressed + ", grouped by site: " + alertsGrouped + ")");
    }

    /** Prints the most-seen domains, busiest first. */
    public void printDomains(int top) {
        List<Map.Entry<String, DomainCount>> list = new ArrayList<>(domains.entrySet());
        list.sort((a, b) -> {
            int c = Long.compare(b.getValue().total(), a.getValue().total());
            return c != 0 ? c : a.getKey().compareTo(b.getKey());
        });
        System.out.printf("%-4s %-46s %7s %7s %7s %8s%n", "#", "Domain", "DNS", "TLS", "HTTP", "Total");
        int rank = 1;
        for (Map.Entry<String, DomainCount> e : list) {
            if (rank > top) break;
            DomainCount d = e.getValue();
            String name = e.getKey().length() > 46 ? e.getKey().substring(0, 43) + "..." : e.getKey();
            System.out.printf("%-4d %-46s %7d %7d %7d %8d%n", rank++, name, d.dns, d.tls, d.http, d.total());
        }
        if (list.size() > top) System.out.println("... and " + (list.size() - top) + " more domains");
    }
}
