package dip.fsd.engine;

import dip.fsd.PortScanDetector;
import org.pcap4j.packet.*;

import static dip.fsd.engine.Alert.Severity;
import static dip.fsd.engine.Alert.Type;

/**
 * The per-packet work: parse -> track the flow -> read names -> apply rules and detectors -> raise alerts.
 *
 * One analyzer = one owner thread. It holds its own flow table, detectors, de-duplication state and stats,
 * so it needs no synchronization. Only the (immutable) rule snapshot and the traffic monitor are shared.
 * Alerts only FLAG traffic; nothing is blocked in Phase 5.
 */
public final class PacketAnalyzer {

    private final EngineContext ctx;
    private final DetectionConfig cfg;
    private final Stats stats = new Stats();
    private final PortScanDetector scanDetector = new PortScanDetector();
    private final Detectors.RepeatCounter repeats;
    private final Detectors.Deduper dedupe;
    private final FlowTable flows;

    public PacketAnalyzer() { this(EngineContext.defaults()); }

    public PacketAnalyzer(EngineContext ctx) {
        this.ctx = ctx;
        this.cfg = ctx.cfg;
        this.repeats = new Detectors.RepeatCounter(cfg.repeatWindowMs);
        this.dedupe = new Detectors.Deduper(cfg.alertCooldownMs);
        this.flows = new FlowTable(cfg.flowIdleMs, stats);
    }

    public Stats stats() { return stats; }

    /** Call once when no more packets will arrive: closes still-open flows so their totals are counted. */
    public void finish() { flows.closeAll(); }

    public void process(Frame frame) {
        try {
            analyze(frame);
        } catch (RuntimeException e) {          // one odd packet must never kill a worker thread
            stats.malformed++;
        }
    }

    private void analyze(Frame frame) {
        byte[] raw = frame.data();
        long ts = frame.tsMillis();
        stats.processed++;
        stats.bytes += raw.length;
        ctx.traffic.record(ts, raw.length);

        Packet packet;
        try {
            packet = EthernetPacket.newPacket(raw, 0, raw.length);   // the real parsing cost
        } catch (IllegalRawDataException e) {
            stats.malformed++;
            return;
        }

        IpV4Packet ip4 = packet.get(IpV4Packet.class);
        IpV6Packet ip6 = packet.get(IpV6Packet.class);
        String src, dst;

        if (ip4 != null) {
            stats.ipv4++;
            src = ip4.getHeader().getSrcAddr().getHostAddress();
            dst = ip4.getHeader().getDstAddr().getHostAddress();
        } else if (ip6 != null) {
            stats.ipv6++;
            src = ip6.getHeader().getSrcAddr().getHostAddress();
            dst = ip6.getHeader().getDstAddr().getHostAddress();
        } else if (packet.contains(ArpPacket.class)) {
            stats.arp++;
            return;
        } else {
            return;
        }

        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);

        int proto, srcPort = 0, dstPort = 0;
        if (tcp != null) {
            proto = 6;
            srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            dstPort = tcp.getHeader().getDstPort().valueAsInt();
        } else if (udp != null) {
            proto = 17;
            srcPort = udp.getHeader().getSrcPort().valueAsInt();
            dstPort = udp.getHeader().getDstPort().valueAsInt();
        } else if (icmp != null) {
            proto = 1;
        } else {
            return;
        }

        RuleSet rules = ctx.rules.current();
        Flow flow = flows.touch(src, srcPort, dst, dstPort, proto, ts, raw.length);
        if (flow.fresh) {
            flow.fresh = false;
            onNewFlow(flow, rules);
        }

        if (tcp != null) {
            stats.tcp++;
            TcpPacket.TcpHeader t = tcp.getHeader();
            if (t.getSyn() && !t.getAck()) onSyn(src, dst, dstPort, ts);

            byte[] pl = payloadOf(tcp.getPayload());
            if (pl != null) {
                if (DomainExtractor.isClientHello(pl)) {                     // HTTPS: first packet of a connection
                    stats.tlsClientHello++;
                    String sni = DomainExtractor.sni(pl);
                    if (sni != null) { stats.tlsSni++; stats.domain(sni).tls++; nameFlow(flow, sni, "TLS", rules, ts); }
                } else {
                    String host = DomainExtractor.httpHost(pl);              // plain HTTP request
                    if (host != null) { stats.httpHost++; stats.domain(host).http++; nameFlow(flow, host, "HTTP", rules, ts); }
                }
            }
        } else if (udp != null) {
            stats.udp++;
            if (dstPort == 53) {                                             // DNS question going to a resolver
                DomainExtractor.DnsQuestion q = DomainExtractor.dnsQuestion(payloadOf(udp.getPayload()));
                if (q != null) {
                    stats.dnsQueries++;
                    if (q.type() == 1) stats.domain(q.name()).dns++;         // one lookup = one A query (AAAA/HTTPS ride along)
                    checkDomain(src, dst, 53, "DNS", q.name(), false, rules, ts);
                }
            }
        } else {
            stats.icmp++;
        }
    }

    // ------------------------------------------------------------------ detection steps

    /** Rules that only need the endpoints: blocked IPs and blocked ports. Runs once per flow. */
    private void onNewFlow(Flow f, RuleSet rules) {
        String ipRule = rules.matchIp(f.srcIp);
        String which = f.srcIp;
        if (ipRule == null) { ipRule = rules.matchIp(f.dstIp); which = f.dstIp; }
        if (ipRule != null) {
            emit(Type.BLOCKED_IP, Severity.MEDIUM, f.srcIp, f.dstIp, f.dstPort, f.label, null,
                 "IP matched configured rule (" + ipRule + ")", "matching address: " + which, f.firstTs);
        }
        if (f.proto != 1 && rules.portBlocked(f.dstPort)) {
            emit(Type.BLOCKED_PORT, Severity.MEDIUM, f.srcIp, f.dstIp, f.dstPort, f.label, null,
                 "Destination port matched configured rule (" + f.dstPort + ")", null, f.firstTs);
        }
    }

    /** A connection attempt (SYN without ACK): port-scan check and repeated-attempt check. */
    private void onSyn(String src, String dst, int dstPort, long ts) {
        PortScanDetector.Level level = scanDetector.record(src, dst, dstPort, ts);
        if (level != PortScanDetector.Level.NORMAL) {
            stats.alerts++;
            emit(Type.PORT_SCAN, level == PortScanDetector.Level.HIGH_RISK ? Severity.HIGH : Severity.MEDIUM,
                 src, dst, dstPort, "TCP", null,
                 "Many different ports probed on one host (" + level + ")",
                 scanDetector.distinctPorts(src, dst) + " distinct ports within 10 s", ts);
        }
        int n = repeats.record(src + ">" + dst + ":" + dstPort, ts);
        if (n >= cfg.repeatThreshold) {
            emit(Type.REPEATED_CONNECTIONS, Severity.MEDIUM, src, dst, dstPort, "TCP", null,
                 "Repeated connection attempts to the same service",
                 n + " connection attempts within " + (cfg.repeatWindowMs / 1000) + " s", ts);
        }
    }

    /** First time a TLS/HTTP flow tells us its name: remember it, then check the rules. */
    private void nameFlow(Flow flow, String domain, String protocol, RuleSet rules, long ts) {
        if (flow.domain != null) return;
        flow.domain = domain;
        flow.label = protocol;
        flow.app = AppClassifier.classify(domain);
        checkDomain(flow.srcIp, flow.dstIp, flow.dstPort, protocol, domain, true, rules, ts);
    }

    private void checkDomain(String src, String dst, int port, String protocol, String domain,
                             boolean applyAppRules, RuleSet rules, long ts) {
        RuleSet.DomainMatch m = rules.matchDomain(domain);
        if (m != null && m.action() == RuleSet.Action.ALLOW) return;        // explicitly exempted

        boolean blocked = false;
        if (m != null) {
            blocked = m.action() == RuleSet.Action.BLOCK;
            emit(blocked ? Type.DOMAIN_BLOCKLIST : Type.DOMAIN_WATCHLIST,
                 blocked ? Severity.HIGH : Severity.MEDIUM, src, dst, port, protocol, domain,
                 "Domain matched configured " + (blocked ? "blocklist" : "watchlist") + " (" + m.rule() + ")", null, ts);
        }

        String app = AppClassifier.classify(domain);
        if (applyAppRules && !blocked && rules.appBlocked(app)) {
            emit(Type.BLOCKED_APP, Severity.MEDIUM, src, dst, port, protocol, domain,
                 "Application matched configured block rule (" + app + ")", null, ts);
        }

        if (m == null && app == null) {
            String why = Detectors.DomainHeuristics.reason(domain, cfg);
            if (why != null) {
                emit(Type.SUSPICIOUS_DOMAIN, Severity.LOW, src, dst, port, protocol, domain,
                     "Domain looks generated or unusually long", why, ts);
            }
        }
    }

    // ------------------------------------------------------------------ alerts

    private void emit(Type type, Severity sev, String src, String dst, int port, String protocol,
                      String domain, String rule, String detail, long ts) {
        if (ctx.ruleAlertsOnly && !type.ruleBased()) return;        // --rules-only: stay quiet unless a configured rule matched
        String key = type + "|" + src + "|" + dst + "|" + protocol + "|" + domain + "|" + rule;
        if (!dedupe.allow(key, ts)) { stats.alertsSuppressed++; return; }
        Alert a = new Alert(ts, type, sev, src, dst, port, protocol, domain, rule, detail);
        stats.addAlert(a);
        ctx.alertCount.incrementAndGet();
        if (ctx.sink != null) ctx.sink.accept(a);
    }

    private static byte[] payloadOf(Packet payload) {
        return payload == null ? null : payload.getRawData();
    }
}
