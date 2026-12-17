package dip.fsd.engine;

import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Phase 5 command line.
 *
 *   analyze  <file.pcap>  [--rules f] [--workers N] [--alerts out.csv] [--top 25] [--show 20]
 *   verify   <file.pcap>  [--rules f] [--workers N]        proves multi-thread == single-thread
 *   live                  [--rules f] [--workers N] [--iface N] [--seconds S] [--save out.pcap] [--alerts out.csv]
 *                         [--replay file.pcap --speed X]   (replay a file through the live pipeline, no Npcap needed)
 *   rules    <rules.txt>                                   check a rules file
 *   selftest                                               quick built-in checks
 *
 * Any command: --rules-only   raise alerts ONLY for traffic that matches your rules file (built-in detectors stay silent)
 * Detection tuning (any command): --repeat N  (SYNs to one host:port in 10 s that count as "repeated attempts")
 *                                  --spike-packets N / --spike-bytes N  (minimum packets or bytes in ONE second to count as a burst)
 */
public final class DpiMain {

    public static void main(String[] args) throws Exception {
        if (args.length == 0) { usage(); return; }
        Map<String, String> opt = new HashMap<>();
        List<String> pos = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("--")) {
                boolean flag = i + 1 >= args.length || args[i + 1].startsWith("--");
                opt.put(args[i], flag ? "true" : args[++i]);
            } else pos.add(args[i]);
        }
        switch (args[0]) {
            case "analyze"  -> analyze(pos, opt);
            case "verify"   -> verify(pos, opt);
            case "live"     -> live(opt);
            case "rules"    -> rules(pos, opt);
            case "selftest" -> System.exit(SelfTest.run() ? 0 : 1);
            default         -> usage();
        }
    }

    // ------------------------------------------------------------------ analyze

    private static void analyze(List<String> pos, Map<String, String> opt) throws Exception {
        if (pos.isEmpty()) { usage(); return; }
        List<Frame> frames = PcapFile.read(Path.of(pos.get(0)));
        int workers = intOpt(opt, "--workers", defaultWorkers());
        RuleManager rm = loadRules(opt);
        DetectionConfig cfg = config(opt);
        System.out.println("Loaded " + frames.size() + " packets from " + pos.get(0) + " | workers: " + workers);

        EngineContext ctx = newContext(rm, cfg, null, opt);
        Result r = workers <= 1 ? SingleThreadEngine.run(frames, ctx)
                                : MultiThreadEngine.run(frames, workers, 256, 64, false, ctx);
        Report.print(r, intOpt(opt, "--top", 25), intOpt(opt, "--show", 20));

        if (opt.containsKey("--alerts")) {
            try (AlertSink.Csv csv = new AlertSink.Csv(Path.of(opt.get("--alerts")))) {
                for (Alert a : r.stats().sortedAlerts()) csv.accept(a);
            }
            System.out.println("All alerts written to " + opt.get("--alerts"));
        }
    }

    // ------------------------------------------------------------------ verify

    private static void verify(List<String> pos, Map<String, String> opt) throws Exception {
        if (pos.isEmpty()) { usage(); return; }
        List<Frame> frames = PcapFile.read(Path.of(pos.get(0)));
        RuleManager rm = loadRules(opt);
        DetectionConfig cfg = config(opt);
        int[] workerCounts = opt.containsKey("--workers")
                ? new int[]{intOpt(opt, "--workers", 4)} : new int[]{2, 4, Math.max(8, Runtime.getRuntime().availableProcessors())};

        Result base = SingleThreadEngine.run(frames, newContext(rm, cfg, null, opt));
        System.out.println("Single-thread reference: " + base.stats().processed + " packets, "
                + base.stats().totalAlerts() + " alerts, " + base.stats().flowsSeen + " flows, "
                + base.stats().domains.size() + " domains");
        boolean allOk = true;
        for (int w : workerCounts) {
            Result m = MultiThreadEngine.run(frames, w, 256, 64, false, newContext(rm, cfg, null, opt));
            List<String> diff = base.stats().diff(m.stats());
            System.out.printf(Locale.ROOT, "  %2d workers: %s%n", w, diff.isEmpty() ? "IDENTICAL" : "DIFFERENT -> " + diff);
            allOk &= diff.isEmpty();
        }
        System.out.println(allOk ? "\nPASS: every counter, domain, application total and alert matches."
                                 : "\nFAIL: results differ (see above).");
    }

    // ------------------------------------------------------------------ live

    private static void live(Map<String, String> opt) throws Exception {
        int workers = intOpt(opt, "--workers", defaultWorkers());
        int seconds = intOpt(opt, "--seconds", 0);
        RuleManager rm = loadRules(opt);
        DetectionConfig cfg = config(opt);

        AlertSink.Csv csv = opt.containsKey("--alerts") ? new AlertSink.Csv(Path.of(opt.get("--alerts"))) : null;
        AlertSink sink = AlertSink.perSite(AlertSink.both(new AlertSink.Console(), csv), cfg.alertCooldownMs);
        EngineContext ctx = newContext(rm, cfg, sink, opt);

        FrameSource source;
        String where;
        boolean replay = opt.containsKey("--replay");
        if (replay) {
            List<Frame> frames = PcapFile.read(Path.of(opt.get("--replay")));
            double speed = Double.parseDouble(opt.getOrDefault("--speed", "1"));
            source = new ReplaySource(frames, speed);
            where = "replay of " + opt.get("--replay") + " (" + frames.size() + " packets, speed " + (speed == 0 ? "max" : speed + "x") + ")";
        } else {
            LiveSource live = LiveSource.open(intOpt(opt, "--iface", -1));
            if (live == null) return;
            source = live;
            where = "interface: " + live.description();
        }
        if (opt.containsKey("--save")) {
            source = new LiveSource.Recording(source, new PcapFile.Writer(Path.of(opt.get("--save"))));
            where += " | saving to " + opt.get("--save");
        }

        LiveEngine engine = new LiveEngine(ctx, workers, 256, 256, !replay);
        System.out.println("Live DPI: " + where + " | workers: " + workers
                + " | rules: " + rm.current().summary() + (seconds > 0 ? " | duration: " + seconds + " s" : " | Ctrl+C to stop"));
        for (String w : rm.current().warnings()) System.out.println("  [rules] warning: " + w);

        AtomicBoolean stop = new AtomicBoolean();
        Thread mainThread = Thread.currentThread();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            stop.set(true);
            try { mainThread.join(); } catch (InterruptedException ignored) { }   // let main print the final report first
        }));

        engine.start();
        long t0 = System.nanoTime(), lastFlush = t0, lastStatus = t0, lastRules = t0;
        try {
            while (!stop.get() && !source.finished() && (seconds <= 0 || System.nanoTime() - t0 < seconds * 1_000_000_000L)) {
                Frame f = source.next();
                if (f != null) engine.offer(f);
                long now = System.nanoTime();
                if (now - lastFlush >= 50_000_000L) { engine.flush(); lastFlush = now; }
                if (now - lastRules >= 2_000_000_000L) {
                    lastRules = now;
                    RuleSet rs = rm.reloadIfChanged();
                    if (rs != null) {
                        System.out.println("[rules] reloaded: " + rs.summary());
                        for (String w : rs.warnings()) System.out.println("  [rules] warning: " + w);
                    }
                }
                if (now - lastStatus >= 5_000_000_000L) {
                    lastStatus = now;
                    ctx.scanTraffic(false);
                    System.out.println(String.format(Locale.ROOT, "[%s] captured %,d | analysed %,d | dropped %,d | alerts %,d",
                            clock(now - t0), engine.captured(), engine.processed(), engine.dropped(), ctx.alertCount.get()));
                }
            }
        } finally {
            source.close();
        }
        System.out.println("Stopping, finishing queued packets ...");
        Result r = engine.stop();
        if (csv != null) csv.close();
        Report.print(r, intOpt(opt, "--top", 25), -1);      // alerts were already printed live
    }

    // ------------------------------------------------------------------ rules

    private static void rules(List<String> pos, Map<String, String> opt) throws Exception {
        if (pos.isEmpty()) { usage(); return; }
        RuleManager rm = new RuleManager();
        RuleSet rs = rm.load(Path.of(pos.get(0)));
        System.out.println("Loaded " + rs.summary());
        for (String w : rs.warnings()) System.out.println("  warning: " + w);
        if (rs.warnings().isEmpty()) System.out.println("  no problems found.");
    }

    // ------------------------------------------------------------------ helpers

    private static RuleManager loadRules(Map<String, String> opt) throws Exception {
        RuleManager rm = new RuleManager();
        if (opt.containsKey("--rules")) {
            RuleSet rs = rm.load(Path.of(opt.get("--rules")));
            System.out.println("Rules: " + rs.summary() + " from " + opt.get("--rules"));
            for (String w : rs.warnings()) System.out.println("  [rules] warning: " + w);
        } else {
            System.out.println("Rules: none (only the built-in detectors run; add --rules rules.txt for blocklists)");
        }
        return rm;
    }

    private static EngineContext newContext(RuleManager rm, DetectionConfig cfg, AlertSink sink, Map<String, String> opt) {
        EngineContext ctx = new EngineContext(rm, cfg, sink);
        ctx.ruleAlertsOnly = opt.containsKey("--rules-only");
        return ctx;
    }

    private static DetectionConfig config(Map<String, String> opt) {
        DetectionConfig c = new DetectionConfig();
        c.repeatThreshold = intOpt(opt, "--repeat", c.repeatThreshold);
        c.spikeMinPackets = intOpt(opt, "--spike-packets", (int) c.spikeMinPackets);
        c.spikeMinBytes = Long.parseLong(opt.getOrDefault("--spike-bytes", String.valueOf(c.spikeMinBytes)));
        return c;
    }

    private static int intOpt(Map<String, String> opt, String key, int dflt) {
        return opt.containsKey(key) ? Integer.parseInt(opt.get(key)) : dflt;
    }

    private static int defaultWorkers() { return Math.max(2, Runtime.getRuntime().availableProcessors()); }

    private static String clock(long nanos) {
        long s = nanos / 1_000_000_000L;
        return String.format("%02d:%02d", s / 60, s % 60);
    }

    private static void usage() {
        System.out.println("""
                Usage:
                  analyze  <file.pcap> [--rules rules.txt] [--workers N] [--alerts out.csv] [--top 25] [--show 20]
                  verify   <file.pcap> [--rules rules.txt] [--workers N]
                  live     [--rules rules.txt] [--workers N] [--iface N] [--seconds S] [--save out.pcap] [--alerts out.csv]
                           [--replay file.pcap [--speed X]]
                  rules    <rules.txt>
                  selftest
                Any command: --rules-only   (only alert on matches from your rules file)
                             --repeat N   (SYNs to one host:port in 10 s that count as repeated attempts, default 25)
                             --spike-packets N   (default 1000)   --spike-bytes N   (default 5000000)
                """);
    }
}
