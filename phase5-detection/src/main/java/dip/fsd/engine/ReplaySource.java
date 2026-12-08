package dip.fsd.engine;

import java.util.List;

/**
 * Feeds a recorded capture through the LIVE pipeline, so everything can be tested and demonstrated
 * without Npcap or a network. speed 1 = real time, 10 = ten times faster, 0 = as fast as possible.
 */
public final class ReplaySource implements FrameSource {

    private final List<Frame> frames;
    private final double speed;
    private int index;
    private long startNanos = -1;
    private long firstTs;

    public ReplaySource(List<Frame> frames, double speed) { this.frames = frames; this.speed = speed; }

    @Override public Frame next() throws InterruptedException {
        if (index >= frames.size()) return null;
        Frame f = frames.get(index);
        if (speed > 0) {
            if (startNanos < 0) { startNanos = System.nanoTime(); firstTs = f.tsMillis(); }
            long dueNanos = (long) ((f.tsMillis() - firstTs) / speed * 1_000_000.0);
            long waitNanos = dueNanos - (System.nanoTime() - startNanos);
            if (waitNanos > 0) {
                long ms = Math.min(waitNanos / 1_000_000, 100);
                if (ms > 0) Thread.sleep(ms);
                if (dueNanos > System.nanoTime() - startNanos) return null;    // not due yet: let the caller flush / check for stop
            }
        }
        index++;
        return f;
    }

    @Override public boolean finished() { return index >= frames.size(); }
    @Override public void close() { }
}
