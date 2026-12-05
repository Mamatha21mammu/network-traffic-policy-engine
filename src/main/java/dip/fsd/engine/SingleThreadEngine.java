package dip.fsd.engine;

import java.util.List;

/** Baseline: one thread does everything, one packet after another. */
public final class SingleThreadEngine {

    private SingleThreadEngine() { }

    public static Result run(List<Frame> frames) {
        PacketAnalyzer analyzer = new PacketAnalyzer();

        long start = System.nanoTime();
        for (Frame f : frames) {
            analyzer.process(f);
        }
        long elapsed = System.nanoTime() - start;

        return new Result("single-thread", 1, frames.size(), analyzer.stats(), elapsed, 0);
    }
}
