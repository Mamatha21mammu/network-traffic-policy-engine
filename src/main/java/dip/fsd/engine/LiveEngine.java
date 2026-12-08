package dip.fsd.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The streaming version of MultiThreadEngine, for live capture.
 *
 *   capture thread -> offer() -> FlowRouter -> batch -> BlockingQueue (one per worker) -> worker -> alerts
 *
 * The caller (the capture loop) calls offer() for every frame and flush() regularly, so that a half-full
 * batch never sits waiting while traffic is quiet. When a queue is full the capture thread must not wait
 * (it would lose packets inside the network card anyway), so with dropWhenFull the batch is dropped and COUNTED.
 */
public final class LiveEngine {

    private static final List<Frame> POISON = new ArrayList<>(0);

    private final EngineContext ctx;
    private final int workers, batchSize;
    private final boolean dropWhenFull;
    private final List<BlockingQueue<List<Frame>>> queues = new ArrayList<>();
    private final List<Future<Stats>> futures = new ArrayList<>();
    private final ExecutorService pool;
    private final List<List<Frame>> buffers = new ArrayList<>();
    private final AtomicLong processed = new AtomicLong();
    private long captured, dropped, startNanos;
    private int roundRobin;

    public LiveEngine(EngineContext ctx, int workers, int batchSize, int queueCapacityBatches, boolean dropWhenFull) {
        this.ctx = ctx; this.workers = workers; this.batchSize = batchSize; this.dropWhenFull = dropWhenFull;
        for (int i = 0; i < workers; i++) {
            queues.add(new ArrayBlockingQueue<>(queueCapacityBatches));
            buffers.add(new ArrayList<>(batchSize));
        }
        pool = Executors.newFixedThreadPool(workers);
    }

    public long captured() { return captured; }
    public long dropped() { return dropped; }
    public long processed() { return processed.get(); }

    public void start() {
        startNanos = System.nanoTime();
        for (int i = 0; i < workers; i++) {
            final BlockingQueue<List<Frame>> q = queues.get(i);
            futures.add(pool.submit(() -> {
                PacketAnalyzer analyzer = new PacketAnalyzer(ctx);
                while (true) {
                    List<Frame> batch = q.take();
                    if (batch == POISON) break;
                    for (Frame f : batch) analyzer.process(f);
                    processed.addAndGet(batch.size());
                }
                analyzer.finish();
                return analyzer.stats();
            }));
        }
    }

    /** Capture thread only. */
    public void offer(Frame f) throws InterruptedException {
        captured++;
        int s = FlowRouter.shardOf(f.data(), workers);
        if (s < 0) s = Math.floorMod(roundRobin++, workers);
        List<Frame> buf = buffers.get(s);
        buf.add(f);
        if (buf.size() >= batchSize) hand(s);
    }

    /** Capture thread only: pushes partly-filled batches to the workers now. */
    public void flush() throws InterruptedException {
        for (int i = 0; i < workers; i++) if (!buffers.get(i).isEmpty()) hand(i);
    }

    private void hand(int s) throws InterruptedException {
        List<Frame> batch = buffers.get(s);
        buffers.set(s, new ArrayList<>(batchSize));
        if (dropWhenFull) {
            if (!queues.get(s).offer(batch)) dropped += batch.size();
        } else {
            queues.get(s).put(batch);
        }
    }

    /** Flushes, tells every worker to finish, waits for them and merges their results. */
    public Result stop() throws Exception {
        for (int i = 0; i < workers; i++) {
            if (!buffers.get(i).isEmpty()) queues.get(i).put(buffers.get(i));
            queues.get(i).put(POISON);                       // blocking put: shutdown must not lose the tail
        }
        Stats total = new Stats();
        for (Future<Stats> f : futures) total.merge(f.get());
        ctx.finalizeInto(total);
        long elapsed = System.nanoTime() - startNanos;
        pool.shutdown();
        return new Result("live", workers, captured, total, elapsed, dropped);
    }
}
