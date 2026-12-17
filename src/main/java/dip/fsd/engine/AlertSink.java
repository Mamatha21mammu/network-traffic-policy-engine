package dip.fsd.engine;

import java.io.*;
import java.nio.file.*;

/** Where alerts go the moment they are raised. Implementations must be thread-safe (workers call them). */
public interface AlertSink {

    void accept(Alert alert);

    /** Prints each alert block to the console. */
    final class Console implements AlertSink {
        @Override public synchronized void accept(Alert a) { System.out.println(a.format()); }
    }

    /** Appends alerts to a CSV file, flushing every line so nothing is lost on Ctrl+C. */
    final class Csv implements AlertSink, Closeable {
        private final BufferedWriter out;

        public Csv(Path path) throws IOException {
            boolean fresh = !Files.exists(path) || Files.size(path) == 0;
            out = Files.newBufferedWriter(path, java.nio.charset.StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            if (fresh) { out.write(Alert.csvHeader()); out.newLine(); out.flush(); }
        }

        @Override public synchronized void accept(Alert a) {
            try { out.write(a.csvLine()); out.newLine(); out.flush(); } catch (IOException ignored) { }
        }

        @Override public synchronized void close() throws IOException { out.close(); }
    }

    /**
     * Live version of "one alert per site": the first rule-match alert for a site is passed on, further
     * matches for the same source and rule inside the cooldown window are held back (they are still
     * counted in the final report). Everything that isn't a name-based rule alert passes straight through.
     */
    static AlertSink perSite(AlertSink next, long cooldownMs) {
        java.util.Map<String, Long> windowStart = new java.util.HashMap<>();
        return new AlertSink() {
            @Override public synchronized void accept(Alert a) {
                if (!SiteGrouper.groupable(a)) { next.accept(a); return; }
                String key = SiteGrouper.key(a);
                Long start = windowStart.get(key);
                if (start != null && Math.abs(a.tsMillis() - start) < cooldownMs) return;
                windowStart.put(key, a.tsMillis());
                next.accept(a);
            }
        };
    }

    static AlertSink both(AlertSink a, AlertSink b) {
        if (a == null) return b;
        if (b == null) return a;
        return alert -> { a.accept(alert); b.accept(alert); };
    }
}
