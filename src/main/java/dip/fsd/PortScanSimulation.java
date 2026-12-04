package dip.fsd;

import java.util.Scanner;

public class PortScanSimulation {
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        System.out.print("Number of distinct ports to scan: ");
        int n = sc.nextInt();

        PortScanDetector detector = new PortScanDetector();
        long t = System.currentTimeMillis();
        PortScanDetector.Level level = PortScanDetector.Level.NORMAL;

        for (int port = 1; port <= n; port++) {
            level = detector.record("10.0.0.5", "10.0.0.10", port, t);
            t += 50; // 50 ms between packets, so all fall inside 10 s
        }

        System.out.println("Distinct ports: " + detector.distinctPorts("10.0.0.5", "10.0.0.10"));
        System.out.println("Classification: " + level);
    }
}