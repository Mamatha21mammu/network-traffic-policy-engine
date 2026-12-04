package dip.fsd;

import java.net.*;
import java.util.Scanner;

public class TrafficSender {
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        System.out.print("Target IP (your own machine/device): ");
        String target = sc.next();
        System.out.print("Number of ports to try: ");
        int n = sc.nextInt();

        for (int port = 1; port <= n; port++) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(target, port), 100);
            } catch (Exception ignored) {
                // closed/filtered ports are expected, the SYN was still sent
            }
        }
        System.out.println("Sent connection attempts to " + n + " ports");
    }
}