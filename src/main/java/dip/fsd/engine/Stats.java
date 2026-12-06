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

    public long processed, malformed, bytes;
    public long ipv4, ipv6, arp, tcp, udp, icmp, alerts;
    public long dnsQueries, tlsClientHello, tlsSni, httpHost;
    public final HashMap<String, DomainCount> domains = new HashMap<>();

    public DomainCount domain(String name) { return domains.computeIfAbsent(name, k -> new DomainCount()); }

    public void merge(Stats o) {
        processed += o.processed; malformed += o.malformed; bytes += o.bytes;
        ipv4 += o.ipv4; ipv6 += o.ipv6; arp += o.arp;
        tcp += o.tcp; udp += o.udp; icmp += o.icmp; alerts += o.alerts;
        dnsQueries += o.dnsQueries; tlsClientHello += o.tlsClientHello;
        tlsSni += o.tlsSni; httpHost += o.httpHost;
        for (Map.Entry<String, DomainCount> e : o.domains.entrySet()) {
            DomainCount d = domain(e.getKey());
            d.dns += e.getValue().dns; d.tls += e.getValue().tls; d.http += e.getValue().http;
        }
    }

    /** True when every counter and every per-domain count is identical (proves multi == single). */
    public boolean sameCountsAs(Stats o) {
        if (!(processed == o.processed && malformed == o.malformed && bytes == o.bytes
                && ipv4 == o.ipv4 && ipv6 == o.ipv6 && arp == o.arp
                && tcp == o.tcp && udp == o.udp && icmp == o.icmp && alerts == o.alerts
                && dnsQueries == o.dnsQueries && tlsClientHello == o.tlsClientHello
                && tlsSni == o.tlsSni && httpHost == o.httpHost
                && domains.size() == o.domains.size())) return false;
        for (Map.Entry<String, DomainCount> e : domains.entrySet()) {
            DomainCount x = o.domains.get(e.getKey());
            if (x == null || !x.same(e.getValue())) return false;
        }
        return true;
    }

    public void print() {
        System.out.println("  Packets processed : " + processed + " (malformed: " + malformed + ")");
        System.out.println("  Bytes             : " + bytes);
        System.out.println("  IPv4 / IPv6 / ARP : " + ipv4 + " / " + ipv6 + " / " + arp);
        System.out.println("  TCP / UDP / ICMP  : " + tcp + " / " + udp + " / " + icmp);
        System.out.println("  Port-scan alerts  : " + alerts);
        System.out.println("  DNS queries       : " + dnsQueries);
        System.out.println("  TLS ClientHello   : " + tlsClientHello + " (SNI read: " + tlsSni + ")");
        System.out.println("  HTTP Host headers : " + httpHost);
        System.out.println("  Unique domains    : " + domains.size());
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
