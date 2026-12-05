package dip.fsd.engine;

/**
 * Plain counters. NOT thread-safe on purpose: every worker owns its own Stats,
 * and the results are merged once at the end (no locks, no contention).
 */
public final class Stats {
    public long processed, malformed, bytes;
    public long ipv4, ipv6, arp, tcp, udp, icmp, alerts;

    public void merge(Stats o) {
        processed += o.processed; malformed += o.malformed; bytes += o.bytes;
        ipv4 += o.ipv4; ipv6 += o.ipv6; arp += o.arp;
        tcp += o.tcp; udp += o.udp; icmp += o.icmp; alerts += o.alerts;
    }

    /** True when every counter is identical (used to prove multi == single). */
    public boolean sameCountsAs(Stats o) {
        return processed == o.processed && malformed == o.malformed && bytes == o.bytes
                && ipv4 == o.ipv4 && ipv6 == o.ipv6 && arp == o.arp
                && tcp == o.tcp && udp == o.udp && icmp == o.icmp && alerts == o.alerts;
    }

    public void print() {
        System.out.println("  Packets processed : " + processed + " (malformed: " + malformed + ")");
        System.out.println("  Bytes             : " + bytes);
        System.out.println("  IPv4 / IPv6 / ARP : " + ipv4 + " / " + ipv6 + " / " + arp);
        System.out.println("  TCP / UDP / ICMP  : " + tcp + " / " + udp + " / " + icmp);
        System.out.println("  Port-scan alerts  : " + alerts);
    }
}
