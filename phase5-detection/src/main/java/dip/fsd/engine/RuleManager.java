package dip.fsd.engine;

import java.io.IOException;
import java.nio.file.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Holds the CURRENT rule snapshot. Workers call current() for every packet (one volatile read, no lock);
 * a reload builds a fresh immutable RuleSet and swaps it in, so rules can change while traffic is flowing.
 */
public final class RuleManager {

    private final AtomicReference<RuleSet> current = new AtomicReference<>(RuleSet.EMPTY);
    private final AtomicInteger version = new AtomicInteger();
    private volatile Path file;
    private volatile long lastModified = -1;

    public RuleSet current() { return current.get(); }
    public int version() { return version.get(); }

    public RuleSet load(Path path) throws IOException {
        RuleSet rs = RuleSet.parseFile(path);
        this.file = path;
        this.lastModified = Files.getLastModifiedTime(path).toMillis();
        current.set(rs);
        version.incrementAndGet();
        return rs;
    }

    public void set(RuleSet rs) { current.set(rs); version.incrementAndGet(); }

    /** Re-reads the rules file if it changed on disk. @return the new RuleSet, or null if nothing changed / reload failed. */
    public RuleSet reloadIfChanged() {
        Path f = file;
        if (f == null) return null;
        try {
            long m = Files.getLastModifiedTime(f).toMillis();
            if (m == lastModified) return null;
            RuleSet rs = RuleSet.parseFile(f);
            lastModified = m;
            current.set(rs);
            version.incrementAndGet();
            return rs;
        } catch (IOException e) {
            return null;                                   // keep the old rules if the file is mid-save or unreadable
        }
    }
}
