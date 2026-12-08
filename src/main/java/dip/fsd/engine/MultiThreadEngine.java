package dip.fsd.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

/**
 * Producer-consumer engine.
 *
 *   producer (this thread, stands in for the capture thread)
 *        |  FlowRouter picks a worker by a SYMMETRIC hash of the two IPs
 *        v
 *   BlockingQueue #0 ... #N-1   (one per worker, holds BATCHES of frames)
 *        v
 *   Worker 0 ... N-1   (each: parse -> analyze -> detect, with its own stats)
 *        v
 *   Stats merged at the end
 *
 * Batching: handing over 256 packets per queue operation instead of 1 removes
 * most of the locking overhead of the queue.
 */
public final class MultiThreadEngine {

    private static final List<Frame> POISON = new ArrayList<>(0);   // "stop" marker (compared by identity)

    private MultiThreadEngine() { }

    /**
     * @param dropWhenFull false = producer waits when a queue is full (no loss, used for benchmarking)
     *                     true  = packet batch is dropped and counted (what a live capture would do)
     */
    public static Result run(List<Frame> frames, int workers, int batchSize,
                             int queueCapacityBatches, boolean dropWhenFull) throws Exception {
        return run(frames, workers, batchSize, queueCapacityBatches, dropWhenFull, EngineContext.defaults());
    }

    public static Result run(List<Frame> frames, int workers, int batchSize,
                             int queueCapacityBatches, boolean dropWhenFull, EngineContext ctx) throws Exception {

        List<BlockingQueue<List<Frame>>> queues = new ArrayList<>();
        for (int i = 0; i < workers; i++) queues.add(new ArrayBlockingQueue<>(queueCapacityBatches));

        ExecutorService pool = Executors.newFixedThreadPool(workers);
        List<Future<Stats>> futures = new ArrayList<>();

        long start = System.nanoTime();

        for (int i = 0; i < workers; i++) {
            final BlockingQueue<List<Frame>> q = queues.get(i);
            futures.add(pool.submit(() -> {
                PacketAnalyzer analyzer = new PacketAnalyzer(ctx);
                while (true) {
                    List<Frame> batch = q.take();
                    if (batch == POISON) break;
                    for (Frame f : batch) analyzer.process(f);
                }
                analyzer.finish();
                return analyzer.stats();
            }));
        }

        // ---- producer ----
        @SuppressWarnings("unchecked")
        List<Frame>[] buffers = new List[workers];
        for (int i = 0; i < workers; i++) buffers[i] = new ArrayList<>(batchSize);

        long dropped = 0;
        int roundRobin = 0;
        for (Frame f : frames) {
            int s = FlowRouter.shardOf(f.data(), workers);
            if (s < 0) s = roundRobin++ % workers;          // non-IP frames: spread evenly
            buffers[s].add(f);
            if (buffers[s].size() >= batchSize) {
                dropped += send(queues.get(s), buffers[s], dropWhenFull);
                buffers[s] = new ArrayList<>(batchSize);
            }
        }
        for (int i = 0; i < workers; i++) {                 // flush leftovers + stop signal
            if (!buffers[i].isEmpty()) queues.get(i).put(buffers[i]);
            queues.get(i).put(POISON);
        }

        Stats total = new Stats();
        for (Future<Stats> fu : futures) total.merge(fu.get());
        ctx.finalizeInto(total);
        long elapsed = System.nanoTime() - start;
        pool.shutdown();

        // dropped frames never reached a worker, so processed + dropped == captured
        return new Result("multi-thread", workers, frames.size(), total, elapsed, dropped);
    }

    private static long send(BlockingQueue<List<Frame>> q, List<Frame> batch, boolean drop)
            throws InterruptedException {
        if (drop) return q.offer(batch) ? 0 : batch.size();
        q.put(batch);                                       // blocks = back-pressure
        return 0;
    }
}
