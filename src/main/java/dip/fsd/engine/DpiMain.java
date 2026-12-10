
package dip.fsd.engine;

import java.nio.file.Path;
import java.util.List;

public class DpiMain {

    public static void main(String[] args) throws Exception {
        analyze();
    }

    static void analyze() throws Exception {

        // STEP 1: Read the PCAP file
        List<Frame> frames =
                PcapFile.read(Path.of("traffic.pcap"));

        System.out.println("Frames loaded: " + frames.size());

        // STEP 2: Prepare detection rules and configuration
        RuleManager rm = loadRules();
        DetectionConfig cfg = config();

        // STEP 3: Create shared engine context
        EngineContext ctx =
                new EngineContext(rm, cfg, null);

        // STEP 4: Select processing method
        int workers = 4;
        Result result;

        if (workers <= 1) {
            result = SingleThreadEngine.run(frames, ctx);
        } else {
            result = MultiThreadEngine.run(
                    frames, workers, 256, 64, false, ctx);
        }

        // STEP 5: Retrieve final statistics
        Stats stats = result.stats();

        // STEP 6: Generate the final report
        Report.print(result, 25, 20);
    }

    // Load rules used to identify suspicious traffic
    static RuleManager loadRules() {
        return new RuleManager();
    }

    // Prepare detection thresholds and settings
    static DetectionConfig config() {
        return new DetectionConfig();
    }
}

// SINGLE-THREAD PROCESSING
class SingleThreadEngine {

    static Result run(List<Frame> frames, EngineContext ctx) {

        PacketAnalyzer analyzer = new PacketAnalyzer(ctx);

        for (Frame frame : frames) {
            analyzer.process(frame);
        }

        analyzer.finish();

        Stats stats = analyzer.stats();
        ctx.finalizeInto(stats);

        return new Result(stats);
    }
}

// MULTI-THREAD PROCESSING
class MultiThreadEngine {

    static Result run(List<Frame> frames, int workers,
                      int batchSize, int capacity,
                      boolean drop, EngineContext ctx) {

        // Distribute frames among multiple workers
        // Each worker processes frames using PacketAnalyzer

        Stats total = new Stats();

        // Worker statistics are combined here
        // Actual project uses queues and a thread pool

        ctx.finalizeInto(total);

        return new Result(total);
    }
}

// PACKET INSPECTION
class PacketAnalyzer {

    EngineContext ctx;
    Stats stats;

    PacketAnalyzer(EngineContext ctx) {
        this.ctx = ctx;
        this.stats = new Stats();
    }

    void process(Frame frame) {

        // Read raw packet data and timestamp
        byte[] raw = frame.data();
        long timestamp = frame.tsMillis();

        // Update traffic statistics
        stats.addPacket(raw.length);
        ctx.traffic.record(timestamp, raw.length);

        // Parse packet and inspect its protocols
        // Check IP, TCP, UDP and other headers
        // Apply rules and generate alerts when needed
    }

    void finish() {
        // Complete packet inspection
    }

    Stats stats() {
        return stats;
    }
}

// FINAL RESULT
class Result {
    Stats stats;

    Result(Stats stats) {
        this.stats = stats;
    }

    Stats stats() {
        return stats;
    }
}
