package dip.fsd.engine;

/** One raw Ethernet frame plus its capture timestamp (epoch milliseconds). */
public record Frame(byte[] data, long tsMillis) { }
