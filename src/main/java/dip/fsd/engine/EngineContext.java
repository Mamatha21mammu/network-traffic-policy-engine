package dip.fsd.engine;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Everything the workers of one run share: the rules, the thresholds, the traffic monitor and
 * (optionally) a sink that receives alerts the moment they are raised.
 */
public final class EngineContext {

    public final RuleManager rules;
    public final DetectionConfig cfg;
    public final TrafficMonitor traffic;
    public final AlertSink sink;                       // may be null
    public final AtomicLong alertCount = new AtomicLong();   // for the live status line

    /** When true, only alerts caused by YOUR rules are raised; the built-in detectors stay silent. */
    public volatile boolean ruleAlertsOnly;

    private final Stats global = new Stats();          // alerts that don't belong to one worker (traffic spikes)

    public EngineContext(RuleManager rules, DetectionConfig cfg, AlertSink sink) {
        this.rules = rules == null ? new RuleManager() : rules;
        this.cfg = cfg == null ? new DetectionConfig() : cfg;
        this.traffic = new TrafficMonitor(this.cfg);
        this.sink = sink;
    }

    /** No rules, default thresholds, no live sink: what the benchmark uses. */
    public static EngineContext defaults() { return new EngineContext(null, null, null); }

    /** Looks for new traffic spikes and raises them. */
    public synchronized void scanTraffic(boolean includeLastSecond) {
        if (ruleAlertsOnly) return;                        // traffic bursts are not rule matches
        for (Alert a : traffic.detect(includeLastSecond)) {
            global.addAlert(a);
            alertCount.incrementAndGet();
            if (sink != null) sink.accept(a);
        }
    }

    /** Called once when a run ends: final spike scan, then fold the shared alerts into the merged stats. */
    public synchronized void finalizeInto(Stats total) {
        scanTraffic(true);
        total.merge(global);
        total.regroupSites(cfg.alertCooldownMs);           // one alert per site
    }
}
