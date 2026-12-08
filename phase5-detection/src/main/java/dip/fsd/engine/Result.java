package dip.fsd.engine;

/** Outcome of one engine run. */
public record Result(String label, int workers, long captured, Stats stats, long nanos, long dropped) {
    public double millis()        { return nanos / 1_000_000.0; }
    public double packetsPerSec() { return nanos == 0 ? 0 : stats.processed / (nanos / 1_000_000_000.0); }
    public double microsPerPacket() { return stats.processed == 0 ? 0 : nanos / 1000.0 / stats.processed; }
}
