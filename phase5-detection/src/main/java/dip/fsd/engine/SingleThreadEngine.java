package dip.fsd.engine;

import java.util.List;

/** Baseline: one thread does everything, one packet after another. */
public final class SingleThreadEngine {

    private SingleThreadEngine() { }

    public static Result run(List<Frame> frames) {
        return run(frames, EngineContext.defaults());
    }

    public static Result run(List<Frame> frames, EngineContext ctx) {
        PacketAnalyzer analyzer = new PacketAnalyzer(ctx);

        long start = System.nanoTime();
        for (Frame f : frames) {
            analyzer.process(f);
        }
        analyzer.finish();
        Stats stats = analyzer.stats();
        ctx.finalizeInto(stats);
        long elapsed = System.nanoTime() - start;

        return new Result("single-thread", 1, frames.size(), stats, elapsed, 0);
    }
}
