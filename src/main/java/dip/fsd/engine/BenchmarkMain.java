package dip.fsd.engine;

import java.nio.file.Path;
import java.util.*;

/**
 * STEP 1: single-thread only.
 *
 * Usage:
 *   generate <packets> <out.pcap>        make synthetic traffic (no Npcap needed)
 *   capture  <seconds> <out.pcap>        record real traffic from your interface
 *   bench    <file.pcap> [--runs 3]      time the single-threaded engine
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
        int runs = 3;
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--runs")) runs = Integer.parseInt(args[++i]);
            else { usage(); return; }
        }

        System.out.println("Loading " + file + " ...");
        List<Frame> frames = PcapFile.read(file);
        System.out.println("Loaded " + frames.size() + " packets | runs: " + runs
                + " (+1 warm-up, discarded)\n");

        SingleThreadEngine.run(frames);                       // warm-up: lets the JIT compile hot code

        List<Result> results = new ArrayList<>();
        for (int i = 0; i < runs; i++) {
            Result r = SingleThreadEngine.run(frames);
            results.add(r);
            System.out.printf("  run %d: %9.1f ms%n", i + 1, r.millis());
        }
        results.sort(Comparator.comparingLong(Result::nanos));
        Result med = results.get(results.size() / 2);

        System.out.println("\n========== SINGLE-THREAD RESULT (median run) ==========");
        System.out.printf("Time            : %.1f ms%n", med.millis());
        System.out.printf("Packets/sec     : %,.0f%n", med.packetsPerSec());
        System.out.printf("Per packet      : %.2f microseconds%n", med.microsPerPacket());
        System.out.println("\nCounters (multi-thread must reproduce these exactly):");
        med.stats().print();
        System.out.println("=======================================================");
    }

    private static void usage() {
        System.out.println("""
                Usage:
                  generate <packets> <out.pcap>
                  capture  <seconds> <out.pcap>
                  bench    <file.pcap> [--runs 3]
                """);
    }
}
