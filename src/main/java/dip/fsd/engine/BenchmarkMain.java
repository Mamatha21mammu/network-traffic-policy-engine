package dip.fsd.engine;

import java.nio.file.Path;
import java.util.*;

/**
 * Usage:
 *   generate <packets> <out.pcap>                 make synthetic traffic (no Npcap needed)
 *   capture  <seconds> <out.pcap>                 record real traffic from your interface
 *   bench    <file.pcap> [--workers 2,4,8] [--runs 3] [--batch 256] [--queue 64]
 *                        [--drop]                 (drop + count batches when a queue is full)
 */
public final class BenchmarkMain {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) { usage(); return; }

        switch (args[0]) {
            case "generate" -> {
                int n = Integer.parseInt(args[1].replace("_", ""));
                SyntheticPcap.generate(n, Path.of(args[2]), 42);
                System.out.println("Wrote " + n + " synthetic packets to " + args[2]);
            }
            case "capture" -> LiveCapture.captureToFile(Integer.parseInt(args[1]), Path.of(args[2]));
            case "bench"   -> bench(args);
            default        -> usage();
        }
    }

    private static void bench(String[] args) throws Exception {
        Path file = Path.of(args[1]);
        int cores = Runtime.getRuntime().availableProcessors();
        List<Integer> workerCounts = new ArrayList<>(List.of(2, 4, cores));
        int runs = 3, batch = 256, queue = 64;
        boolean drop = false;

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--workers" -> {
                    workerCounts.clear();
                    for (String s : args[++i].split(",")) workerCounts.add(Integer.parseInt(s.trim()));
                }
                case "--runs"  -> runs = Integer.parseInt(args[++i]);
                case "--batch" -> batch = Integer.parseInt(args[++i]);
                case "--queue" -> queue = Integer.parseInt(args[++i]);
                case "--drop"  -> drop = true;
                default -> { usage(); return; }
            }
        }
        workerCounts = new ArrayList<>(new TreeSet<>(workerCounts));

        System.out.println("Loading " + file + " ...");
        List<Frame> frames = PcapFile.read(file);
        System.out.println("Loaded " + frames.size() + " packets | CPU cores: " + cores
                + " | runs: " + runs + " (+1 warm-up, discarded) | batch: " + batch + " | queue: " + queue + " batches/worker\n");

        // ---- single thread ----
        Result base = median(runs, () -> SingleThreadEngine.run(frames));

        List<Result> multi = new ArrayList<>();
        for (int w : workerCounts) {
            final int workers = w, b = batch, q = queue;
            final boolean d = drop;
            multi.add(median(runs, () -> MultiThreadEngine.run(frames, workers, b, q, d)));
        }

        // ---- report ----
        System.out.printf("%-14s %8s %12s %14s %11s %9s %9s %8s%n",
                "Mode", "Workers", "Time (ms)", "Packets/sec", "us/packet", "Speedup", "Dropped", "Same?");
        row(base, base);
        for (Result r : multi) row(r, base);

        System.out.println("\nSingle-thread results (what multi-thread must reproduce):");
        base.stats().print();
        System.out.println("\n'Same?' = YES means every counter (incl. port-scan alerts) equals the single-thread run.");
        if (drop) System.out.println("--drop is on: speedup is n/a when packets were dropped (less work was done); counters differ for the same reason.");
    }

    private interface Job { Result run() throws Exception; }

    /** 1 warm-up run (lets the JIT compile hot code), then 'runs' measured runs -> median by time. */
    private static Result median(int runs, Job job) throws Exception {
        job.run();
        List<Result> rs = new ArrayList<>();
        for (int i = 0; i < runs; i++) rs.add(job.run());
        rs.sort(Comparator.comparingLong(Result::nanos));
        return rs.get(rs.size() / 2);
    }

    private static void row(Result r, Result base) {
        boolean same = r.stats().sameCountsAs(base.stats());
        String speedup = r.dropped() > 0 ? "n/a" : String.format("%.2fx", (double) base.nanos() / r.nanos());
        System.out.printf("%-14s %8d %12.1f %,14.0f %11.2f %9s %9d %8s%n",
                r.label(), r.workers(), r.millis(), r.packetsPerSec(), r.microsPerPacket(),
                speedup, r.dropped(), same ? "YES" : "NO");
    }

    private static void usage() {
        System.out.println("""
                Usage:
                  generate <packets> <out.pcap>
                  capture  <seconds> <out.pcap>
                  bench    <file.pcap> [--workers 2,4,8] [--runs 3] [--batch 256] [--queue 64] [--drop]
                """);
    }
}
