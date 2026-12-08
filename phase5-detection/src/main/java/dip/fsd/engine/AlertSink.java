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

    static AlertSink both(AlertSink a, AlertSink b) {
        if (a == null) return b;
        if (b == null) return a;
        return alert -> { a.accept(alert); b.accept(alert); };
    }
}
