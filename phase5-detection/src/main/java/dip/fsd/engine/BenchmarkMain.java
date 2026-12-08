package dip.fsd.engine;

import java.nio.file.Path;
import java.util.*;

/**
 * Usage:
 *   generate <packets> <out.pcap>                 make synthetic traffic (no Npcap needed)
 *   capture  <seconds> <out.pcap>                 record real traffic from your interface
 *   bench    <file.pcap> [options]
 *
 * bench options:
 *   --mode single|multi|both     what to run (default: both)
 *   --workers 2,4,8              worker counts for multi mode (default: 2,4,cores)
 *   --runs 5                     timed runs per setting; median is reported (default 3)
 *   --batch 256  --queue 64      multi-thread tuning
 *   --baseline <ms>              multi mode only: single-thread time to compute speedup against
 *   --drop                       drop + count batches when a queue is full
 */
public final class BenchmarkMain {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) { usage(); return; }

        switch (args[0]) {
            case "generate" -> {
                int n = Integer.parseInt(args[1].replace("_", ""));
                boolean withDomains = args.length > 3 && args[3].equals("--domains");
                SyntheticPcap.generate(n, Path.of(args[2]), 42, withDomains);
                System.out.println("Wrote " + n + " synthetic packets to " + args[2]
                        + (withDomains ? " (with DNS/TLS/HTTP domain traffic)" : ""));
            }
            case "domains" -> domains(args);
            case "capture" -> LiveCapture.captureToFile(Integer.parseInt(args[1]), Path.of(args[2]));
            case "bench"   -> bench(args);
            default        -> usage();
        }
    }

    /** Phase 5.1: read a capture and list which sites it talked to. */
    private static void domains(String[] args) throws Exception {
        int top = 25;
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--top")) top = Integer.parseInt(args[++i]);
        }
        List<Frame> frames = PcapFile.read(Path.of(args[1]));
        Result r = SingleThreadEngine.run(frames);
        Stats s = r.stats();

        System.out.println("Packets analysed : " + s.processed + "  (TCP " + s.tcp + ", UDP " + s.udp + ")");
        System.out.println("DNS queries      : " + s.dnsQueries);
        System.out.printf("TLS ClientHello  : %d, SNI readable in %d (%.0f%%)%n", s.tlsClientHello, s.tlsSni,
                s.tlsClientHello == 0 ? 0.0 : 100.0 * s.tlsSni / s.tlsClientHello);
        System.out.println("HTTP requests    : " + s.httpHost);
        System.out.println("Unique domains   : " + s.domains.size() + "\n");
        s.printDomains(top);
    }

    private static void bench(String[] args) throws Exception {
        Path file = Path.of(args[1]);
        int cores = Runtime.getRuntime().availableProcessors();
        List<Integer> workerCounts = new ArrayList<>(List.of(2, 4, cores));
        int runs = 3, batch = 256, queue = 64;
        boolean drop = false;
        String mode = "both";
        double baselineMs = -1;

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--mode" -> mode = args[++i];
                case "--workers" -> {
                    workerCounts.clear();
                    for (String s : args[++i].split(",")) workerCounts.add(Integer.parseInt(s.trim()));
                }
                case "--runs"     -> runs = Integer.parseInt(args[++i]);
                case "--batch"    -> batch = Integer.parseInt(args[++i]);
                case "--queue"    -> queue = Integer.parseInt(args[++i]);
                case "--baseline" -> baselineMs = Double.parseDouble(args[++i]);
                case "--drop"     -> drop = true;
                default -> { usage(); return; }
            }
        }
        if (!mode.equals("single") && !mode.equals("multi") && !mode.equals("both")) { usage(); return; }
        workerCounts = new ArrayList<>(new TreeSet<>(workerCounts));

        System.out.println("Loading " + file + " ...");
        List<Frame> frames = PcapFile.read(file);
        System.out.println("Loaded " + frames.size() + " packets | CPU cores: " + cores
                + " | mode: " + mode + " | runs: " + runs + " (+1 warm-up, discarded)");
        if (!mode.equals("single")) System.out.println("batch: " + batch + " | queue: " + queue + " batches/worker");
        System.out.println();

        // ---------- SINGLE ONLY ----------
        if (mode.equals("single")) {
            Result base = runMedian(runs, () -> SingleThreadEngine.run(frames), true);
            System.out.println("\n========== SINGLE-THREAD RESULT (median run) ==========");
            System.out.printf("Time            : %.1f ms%n", base.millis());
            System.out.printf("Packets/sec     : %,.0f%n", base.packetsPerSec());
            System.out.printf("Per packet      : %.2f microseconds%n", base.microsPerPacket());
            System.out.println("\nCounters:");
            base.stats().print();
            System.out.println("=======================================================");
            System.out.printf("%nTo compute speedup in a multi run, add:  --baseline %.1f%n", base.millis());
            return;
        }

        // ---------- MULTI (needs reference counters, and optionally a baseline) ----------
        Result base;
        if (mode.equals("both")) {
            base = runMedian(runs, () -> SingleThreadEngine.run(frames), false);
        } else {
            base = SingleThreadEngine.run(frames);            // one untimed pass, only to validate counters
        }

        List<Result> multi = new ArrayList<>();
        for (int w : workerCounts) {
            final int workers = w, b = batch, q = queue;
            final boolean d = drop;
            System.out.println("Running " + w + " workers ...");
            multi.add(runMedian(runs, () -> MultiThreadEngine.run(frames, workers, b, q, d), false));
        }

        double baseMs = mode.equals("both") ? base.millis() : baselineMs;

        System.out.println();
        System.out.printf("%-14s %8s %12s %14s %11s %9s %9s %8s%n",
                "Mode", "Workers", "Time (ms)", "Packets/sec", "us/packet", "Speedup", "Dropped", "Same?");
        if (mode.equals("both")) printRow(base, baseMs, base);
        for (Result r : multi) printRow(r, baseMs, base);

        System.out.println("\nReference counters (single-thread):");
        base.stats().print();
        System.out.println("\n'Same?' = YES means every counter (incl. port-scan alerts) equals the single-thread run.");
        if (mode.equals("multi") && baselineMs < 0)
            System.out.println("Speedup shows '-' because no --baseline was given (use the single-thread time in ms).");
        if (drop) System.out.println("--drop is on: speedup is n/a when packets were dropped.");
    }

    private interface Job { Result run() throws Exception; }

    /** 1 warm-up run, then 'runs' measured runs -> median by time. */
    private static Result runMedian(int runs, Job job, boolean printEach) throws Exception {
        job.run();
        List<Result> rs = new ArrayList<>();
        for (int i = 0; i < runs; i++) {
            Result r = job.run();
            rs.add(r);
            if (printEach) System.out.printf("  run %d: %9.1f ms%n", i + 1, r.millis());
        }
        rs.sort(Comparator.comparingLong(Result::nanos));
        return rs.get(rs.size() / 2);
    }

    private static void printRow(Result r, double baseMs, Result ref) {
        boolean same = r.stats().sameCountsAs(ref.stats());
        String speedup = (r.dropped() > 0 || baseMs <= 0) ? (r.dropped() > 0 ? "n/a" : "-")
                : String.format("%.2fx", baseMs / r.millis());
        System.out.printf("%-14s %8d %12.1f %,14.0f %11.2f %9s %9d %8s%n",
                r.label(), r.workers(), r.millis(), r.packetsPerSec(), r.microsPerPacket(),
                speedup, r.dropped(), same ? "YES" : "NO");
    }

    private static void usage() {
        System.out.println("""
                Usage:
                  generate <packets> <out.pcap> [--domains]
                  domains  <file.pcap> [--top 25]
                  capture  <seconds> <out.pcap>
                  bench    <file.pcap> [--mode single|multi|both] [--workers 2,4,8] [--runs 3]
                                       [--batch 256] [--queue 64] [--baseline <ms>] [--drop]
                """);
    }
}
