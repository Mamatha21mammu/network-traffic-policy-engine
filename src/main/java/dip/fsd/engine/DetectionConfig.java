package dip.fsd.engine;

/** Tunable thresholds. Defaults are conservative; change them before starting an engine. */
public final class DetectionConfig {
    /** Repeated connection attempts: this many SYNs from one source to the same host:port inside the window. */
    public int repeatThreshold = 25;
    public long repeatWindowMs = 10_000;

    /** The same alert (same source, destination, rule, domain) is raised at most once per cooldown. */
    public long alertCooldownMs = 60_000;

    /** A flow with no packets for this long is considered finished (and a later packet starts a new flow). */
    public long flowIdleMs = 120_000;

    /** Suspicious domains: a label this long AND this random-looking (Shannon entropy, bits per char). */
    public int suspiciousLabelLen = 20;
    public double suspiciousEntropy = 3.6;
    public int longNameLen = 70;

    /** Traffic spikes: need this many seconds of history; a second is a spike if it clears all three tests. Consecutive spike seconds count as ONE burst. */
    public int spikeMinBuckets = 20;
    public double spikeMadFactor = 8;
    public double spikeRatio = 10;
    public long spikeMinPackets = 1_000;
    public long spikeMinBytes = 5_000_000;
}
