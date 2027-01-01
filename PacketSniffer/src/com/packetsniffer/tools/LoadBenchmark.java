package com.packetsniffer.tools;

import com.packetsniffer.capture.PcapReader;

import java.nio.file.Path;
import java.util.Locale;

/** Measures replay-read throughput/peak heap for a capture file. */
public final class LoadBenchmark {
    private LoadBenchmark() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: java -cp out com.packetsniffer.tools.LoadBenchmark <capture>");
            System.exit(2);
        }
        Path input = Path.of(args[0]);
        Runtime runtime = Runtime.getRuntime();
        System.gc();
        long heapBefore = runtime.totalMemory() - runtime.freeMemory();
        long start = System.nanoTime();
        var result = PcapReader.readDetailed(input);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        System.gc();
        long heapAfter = runtime.totalMemory() - runtime.freeMemory();
        double seconds = elapsedMs / 1000.0;
        System.out.printf(Locale.ROOT,
            "capture=%s packets=%d skipped=%d elapsed_ms=%d throughput_packets_per_sec=%.1f heap_delta_mb=%.1f%n",
            input.getFileName(), result.packets().size(), result.skipped(), elapsedMs,
            seconds <= 0 ? 0 : result.packets().size() / seconds,
            (heapAfter - heapBefore) / 1024.0 / 1024.0);
    }
}