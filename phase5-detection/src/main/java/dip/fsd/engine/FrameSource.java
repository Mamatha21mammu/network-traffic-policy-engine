package dip.fsd.engine;

import java.io.Closeable;

/** Anything that hands the engine packets one at a time: a network interface or a recorded file. */
public interface FrameSource extends Closeable {

    /** @return the next frame, or null if nothing arrived during this call's short wait. */
    Frame next() throws Exception;

    /** True once a finite source (a file) has no more frames. A live interface never finishes. */
    boolean finished();
}
