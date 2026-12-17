package dip.fsd.engine;

import java.util.*;

/** A few built-in checks so you can confirm everything works on your own machine: `DpiMain selftest`. */
final class SelfTest {

    private static int failures, total;

    private static void check(boolean ok, String what) {
        total++;
        if (!ok) { failures++; System.out.println("  FAIL: " + what); }
    }

    static boolean run() {
        rules();
        apps();
        router();
        dns();
        heuristics();
        flows();
        traffic();
        status();
        grouping();
        siteVisit();
        System.out.println(failures == 0 ? "selftest: all " + total + " checks passed" : "selftest: " + failures + " of " + total + " checks FAILED");
        return failures == 0;
    }

    private static void rules() {
        RuleSet rs = RuleSet.parse(List.of(
                "# comment", "block-domain bad.com", "block-domain *.wild.test", "watch-domain watch.org",
                "allow-domain good.bad.com", "block-domain ads.good.bad.com", "block-ip 10.0.0.0/8", "block-ip 8.8.8.8",
                "block-ip ::1", "block-port 23", "block-app tiktok", "block-app nonsense", "block-domain nodot", "oops"));
        check(rs.warnings().size() == 3, "3 bad lines should give 3 warnings, got " + rs.warnings());
        check(rs.count() == 10, "10 valid rules expected, got " + rs.count());

        check(is(rs, "bad.com", RuleSet.Action.BLOCK), "bad.com blocked");
        check(is(rs, "www.bad.com", RuleSet.Action.BLOCK), "subdomain of bad.com blocked");
        check(rs.matchDomain("notbad.com") == null, "notbad.com must NOT match bad.com");
        check(is(rs, "good.bad.com", RuleSet.Action.ALLOW), "allow rule is more specific than the block rule");
        check(is(rs, "x.good.bad.com", RuleSet.Action.ALLOW), "allow covers its subdomains");
        check(is(rs, "ads.good.bad.com", RuleSet.Action.BLOCK), "a deeper block rule beats the allow above it");
        check(rs.matchDomain("wild.test") == null, "*.wild.test must not match wild.test itself");
        check(is(rs, "a.wild.test", RuleSet.Action.BLOCK), "*.wild.test matches a subdomain");
        check(is(rs, "watch.org", RuleSet.Action.WATCH), "watch rule");

        check("10.1.2.3".equals(rs.matchIp("10.1.2.3")) == false && rs.matchIp("10.1.2.3") != null, "10.0.0.0/8 matches 10.1.2.3");
        check(rs.matchIp("11.1.2.3") == null, "11.1.2.3 outside the CIDR");
        check(rs.matchIp("8.8.8.8") != null, "exact IP rule");
        check(rs.matchIp("0:0:0:0:0:0:0:1") != null, "IPv6 rule matches pcap4j's address format");
        check(rs.portBlocked(23) && !rs.portBlocked(22), "port rule");
        check(rs.appBlocked("TikTok") && !rs.appBlocked("YouTube"), "app rule");
    }

    private static boolean is(RuleSet rs, String d, RuleSet.Action a) {
        RuleSet.DomainMatch m = rs.matchDomain(d);
        return m != null && m.action() == a;
    }

    private static void apps() {
        check("YouTube".equals(AppClassifier.classify("rr2---sn-8vq54voxpo-cagl.googlevideo.com")), "googlevideo -> YouTube");
        check("Google".equals(AppClassifier.classify("www.google.com")), "google.com -> Google");
        check(AppClassifier.classify("notyoutube.com") == null, "notyoutube.com is not YouTube");
        check("Twitter/X".equals(AppClassifier.canonical("twitter")), "alias twitter");
    }

    private static void router() {
        Random r = new Random(7);
        int[] counts = new int[4];
        boolean symmetric = true;
        for (int i = 0; i < 20_000; i++) {
            byte[] a = new byte[4], b = new byte[4];
            r.nextBytes(a); r.nextBytes(b);
            int fwd = FlowRouter.shardOf(frame(a, b), 4), rev = FlowRouter.shardOf(frame(b, a), 4);
            if (fwd != rev) symmetric = false;
            counts[fwd]++;
        }
        check(symmetric, "request and reply must go to the same worker");
        for (int c : counts) check(c > 20_000 * 0.20, "workers should share load evenly, got " + Arrays.toString(counts));
    }

    private static byte[] frame(byte[] src, byte[] dst) {
        byte[] f = new byte[40];
        f[12] = 0x08; f[13] = 0x00;
        System.arraycopy(src, 0, f, 26, 4);
        System.arraycopy(dst, 0, f, 30, 4);
        return f;
    }

    private static void dns() {
        byte[] q = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'W', 'w', 'w', 3, 'a', 'b', 'c', 0, 0, 28, 0, 1};
        DomainExtractor.DnsQuestion d = DomainExtractor.dnsQuestion(q);
        check(d != null && d.name().equals("www.abc") && d.type() == 28, "DNS question name + type (AAAA)");
        q[2] = (byte) 0x81;                                     // QR=1: a response, must be ignored
        check(DomainExtractor.dnsQuestion(q) == null, "DNS responses are ignored");
    }

    /** Recreates a real visit: a DNS lookup plus four HTTPS connections to three leetcode.com names. */
    private static void siteVisit() {
        byte[] mac1 = {2, 0, 0, 0, 0, 1}, mac2 = {2, 0, 0, 0, 0, 2};
        int me = SyntheticPcap.ip(10, 60, 196, 30), resolver = SyntheticPcap.ip(10, 60, 196, 1);
        int s1 = SyntheticPcap.ip(172, 66, 154, 160), s2 = SyntheticPcap.ip(104, 20, 41, 79);
        Random r = new Random(5);
        long t0 = 10_000_000L;
        List<Frame> frames = new ArrayList<>();
        frames.add(new Frame(SyntheticPcap.withPayload(mac2, mac1, me, resolver, 17, 50111, 53, 0, SyntheticPcap.dnsQuery("leetcode.com", r)), t0));
        String[] host = {"leetcode.com", "assets.leetcode.com", "collaboration-ws.leetcode.com", "leetcode.com"};
        int[] server = {s1, s2, s1, s2};
        long[] at = {1_500, 2_000, 20_000, 35_000};
        for (int i = 0; i < host.length; i++)
            frames.add(new Frame(SyntheticPcap.withPayload(mac2, mac1, me, server[i], 6, 52000 + i, 443, 0x18, SyntheticPcap.clientHello(host[i], r)), t0 + at[i]));

        RuleManager rm = new RuleManager();
        rm.set(RuleSet.parse(List.of("block-domain leetcode.com")));
        try {
            Result single = SingleThreadEngine.run(frames, new EngineContext(rm, null, null));
            Stats st = single.stats();
            check(st.alertsByType.getOrDefault("DOMAIN_BLOCKLIST", 0L) == 1, "one visit = ONE alert, got " + st.alertsByType);
            check(st.alertsGrouped == 4, "4 further matches folded into it, got " + st.alertsGrouped);
            Alert a = st.alertLog.isEmpty() ? null : st.alertLog.get(0);
            check(a != null && a.detail() != null && a.detail().startsWith("5 matches across 3 names"), "the alert says what was folded in: " + (a == null ? null : a.detail()));
            for (int w : new int[]{2, 4, 8}) {
                Result multi = MultiThreadEngine.run(frames, w, 256, 64, false, new EngineContext(rm, null, null));
                check(st.diff(multi.stats()).isEmpty(), "multi-thread (" + w + " workers) gives the same single alert: " + st.diff(multi.stats()));
            }
        } catch (Exception e) {
            check(false, "site visit test crashed: " + e);
        }
    }

    private static void grouping() {
        String rule = "Domain matched configured blocklist (leetcode.com)";
        List<Alert> in = new ArrayList<>();
        String[] names = {"leetcode.com", "assets.leetcode.com", "leetcode.com", "collaboration-ws.leetcode.com", "assets.leetcode.com"};
        for (int i = 0; i < names.length; i++)
            in.add(new Alert(1_000_000L + i * 8_000L, Alert.Type.DOMAIN_BLOCKLIST, Alert.Severity.HIGH, "10.0.0.5", "1.1.1." + i, 443, "TLS", names[i], rule, null));
        in.add(new Alert(1_000_000L + 90_000L, Alert.Type.DOMAIN_BLOCKLIST, Alert.Severity.HIGH, "10.0.0.5", "1.1.1.9", 443, "TLS", "leetcode.com", rule, null));   // 90 s later
        in.add(new Alert(1_000_000L + 1_000L, Alert.Type.DOMAIN_BLOCKLIST, Alert.Severity.HIGH, "10.0.0.6", "1.1.1.9", 443, "TLS", "leetcode.com", rule, null));       // other source
        in.add(new Alert(1_000_000L + 2_000L, Alert.Type.PORT_SCAN, Alert.Severity.MEDIUM, "10.0.0.5", "1.1.1.9", 22, "TCP", null, "scan", null));                      // not groupable
        in.sort(Alert.ORDER);
        List<Alert> out = SiteGrouper.group(in, 60_000);
        check(out.size() == 4, "8 alerts -> 4 (site window 1, site window 2, other source, scan), got " + out.size());
        Alert first = out.stream().filter(a -> a.type() == Alert.Type.DOMAIN_BLOCKLIST && "10.0.0.5".equals(a.srcIp())).findFirst().orElse(null);
        check(first != null && first.detail() != null && first.detail().startsWith("5 matches across 3 names"),
                "the first window folds 5 matches across 3 names, got " + (first == null ? null : first.detail()));
        check(out.stream().anyMatch(a -> a.type() == Alert.Type.PORT_SCAN), "scan alerts are never grouped");

        AlertSink.perSite(a -> { }, 60_000);
        List<Alert> shown = new ArrayList<>();
        AlertSink live = AlertSink.perSite(shown::add, 60_000);
        for (Alert a : in) live.accept(a);
        check(shown.size() == 4, "the live per-site filter also shows 4, got " + shown.size());
    }

    private static void status() {
        Alert rule = new Alert(0, Alert.Type.DOMAIN_BLOCKLIST, Alert.Severity.HIGH, "a", "b", 443, "TLS", "x.com", "r", null);
        Alert det = new Alert(0, Alert.Type.PORT_SCAN, Alert.Severity.MEDIUM, "a", "b", 1, "TCP", null, "r", null);
        check("FLAGGED".equals(rule.status()), "a rule match is FLAGGED");
        check("DETECTED".equals(det.status()), "a built-in detector alert is DETECTED");

        // 40 different ports on one host: a port scan, and port 23 is on the rules list
        RuleManager rm = new RuleManager();
        rm.set(RuleSet.parse(List.of("block-port 23")));
        byte[] mac1 = {2, 0, 0, 0, 0, 1}, mac2 = {2, 0, 0, 0, 0, 2};
        int ipA = SyntheticPcap.ip(192, 168, 1, 5), ipB = SyntheticPcap.ip(34, 1, 2, 3);
        for (boolean only : new boolean[]{false, true}) {
            EngineContext c = new EngineContext(rm, null, null);
            c.ruleAlertsOnly = only;
            PacketAnalyzer an = new PacketAnalyzer(c);
            Random r = new Random(3);
            for (int p = 1; p <= 40; p++) an.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50000 + p, p, 0x02, 0, r), 1_000 + p * 10L));
            an.finish();
            Map<String, Long> got = an.stats().alertsByType;
            check(got.getOrDefault("BLOCKED_PORT", 0L) == 1, "the port rule fires once (rules-only=" + only + ")");
            check(only == !got.containsKey("PORT_SCAN"), "port-scan alerts appear only when rules-only is off, got " + got);
        }
    }

    private static void traffic() {
        // 60 quiet seconds (~30 packets/s) with ordinary page-load bursts of 600 packets: nothing should fire
        TrafficMonitor quiet = new TrafficMonitor(new DetectionConfig());
        for (int sec = 0; sec < 60; sec++) {
            int n = (sec % 15 == 7) ? 600 : 30;
            for (int k = 0; k < n; k++) quiet.record(sec * 1000L + k, 1_000);
        }
        check(quiet.detect(true).isEmpty(), "ordinary page-load bursts must not raise traffic alerts");

        // a real burst lasting 3 seconds = exactly ONE alert
        TrafficMonitor burst = new TrafficMonitor(new DetectionConfig());
        for (int sec = 0; sec < 60; sec++) {
            int n = (sec >= 30 && sec <= 32) ? 20_000 : 30;
            for (int k = 0; k < n; k++) burst.record(sec * 1000L + (k % 1000), 1_000);
        }
        check(burst.detect(true).size() == 1, "a 3-second burst must raise one alert");
        check(burst.detect(true).isEmpty(), "the same burst is not reported twice");
    }

    private static void flows() {
        byte[] a = {(byte) 192, (byte) 168, 1, 5}, b = {34, 1, 2, 3};
        int ipA = SyntheticPcap.ip(192, 168, 1, 5), ipB = SyntheticPcap.ip(34, 1, 2, 3);
        byte[] mac1 = {2, 0, 0, 0, 0, 1}, mac2 = {2, 0, 0, 0, 0, 2};
        Random r = new Random(1);
        PacketAnalyzer an = new PacketAnalyzer();
        an.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50000, 443, 0x02, 0, r), 1_000));          // SYN  A -> B
        an.process(new Frame(SyntheticPcap.tcp(mac1, mac2, ipB, ipA, 443, 50000, 0x12, 0, r), 1_020));          // SYN-ACK B -> A
        an.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50000, 443, 0x10, 0, r), 1_040));          // ACK  A -> B
        an.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50001, 443, 0x02, 0, r), 1_060));          // a different connection
        an.finish();
        check(an.stats().flowsSeen == 2, "request and reply share one flow (expected 2 flows, got " + an.stats().flowsSeen + ")");
        Stats.AppCount t = an.stats().apps.get("Unclassified TCP");
        check(t != null && t.flows == 2 && t.packets == 4, "flow totals: 2 flows / 4 packets");

        // a packet far later than the idle timeout starts a NEW flow
        PacketAnalyzer an2 = new PacketAnalyzer();
        an2.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50000, 443, 0x10, 0, r), 1_000));
        an2.process(new Frame(SyntheticPcap.tcp(mac2, mac1, ipA, ipB, 50000, 443, 0x10, 0, r), 1_000 + 130_000));
        an2.finish();
        check(an2.stats().flowsSeen == 2, "an idle gap longer than the timeout starts a new flow");
    }

    private static void heuristics() {
        for (String d : new String[]{"ye1.c.lencr.org", "o6871.ingest.sentry.io", "default.exp-tas.com", "ipv6.msftconnecttest.com",
                "challenges.cloudflare.com", "pagead2.googlesyndication.com", "fundingchoicesmessages.google.com",
                "content-autofill.googleapis.com", "rr2---sn-8vq54voxpo-cagl.googlevideo.com", "encrypted-tbn0.gstatic.com"}) {
            // the engine only runs this test on names that belong to no known application
            boolean flagged = AppClassifier.classify(d) == null && Detectors.DomainHeuristics.reason(d, new DetectionConfig()) != null;
            check(!flagged, "real-world name wrongly flagged: " + d);
        }
        DetectionConfig cfg = new DetectionConfig();
        check(Detectors.DomainHeuristics.reason("q3x9k2m7p1z8w4n6v5b0c2d4f6.dga-example.test", cfg) != null, "random name flagged");
        check(Detectors.DomainHeuristics.reason("www.google.com", cfg) == null, "normal name not flagged");
        check(Detectors.DomainHeuristics.reason("collaboration-ws.leetcode.com", cfg) == null, "normal long-ish name not flagged");
        check(Detectors.DomainHeuristics.reason("a".repeat(30) + ".b".repeat(20) + ".com", cfg) != null, "very long name flagged");
    }
}
