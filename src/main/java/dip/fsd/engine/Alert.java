package dip.fsd.engine;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;

/** One security finding. Phase 5 only FLAGS traffic; blocking can come later. */
public record Alert(long tsMillis, Type type, Severity severity, String srcIp, String dstIp, int dstPort,
                    String protocol, String domain, String rule, String detail) {

    public enum Severity { LOW, MEDIUM, HIGH }

    /** ruleBased = true when the alert exists because traffic matched a rule YOU wrote in the rules file. */
    public enum Type {
        DOMAIN_BLOCKLIST(true), DOMAIN_WATCHLIST(true), BLOCKED_APP(true), BLOCKED_IP(true), BLOCKED_PORT(true),
        PORT_SCAN(false), REPEATED_CONNECTIONS(false), SUSPICIOUS_DOMAIN(false), TRAFFIC_SPIKE(false);

        private final boolean ruleBased;
        Type(boolean ruleBased) { this.ruleBased = ruleBased; }
        public boolean ruleBased() { return ruleBased; }
    }

    /** Matched one of your configured rules. */
    public static final String FLAGGED = "FLAGGED";
    /** Found by a built-in detector (port scan, repeated attempts, odd name, traffic burst): no rule of yours involved. */
    public static final String DETECTED = "DETECTED";

    /** Nothing is blocked in Phase 5: the status says WHY the alert exists, not what was done to the traffic. */
    public String status() { return type.ruleBased() ? FLAGGED : DETECTED; }

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    public static final Comparator<Alert> ORDER =
            Comparator.comparingLong(Alert::tsMillis).thenComparing(Alert::signature);

    public String time() { return TIME.format(Instant.ofEpochMilli(tsMillis)); }

    /** Every field in one string: used to prove single-thread and multi-thread produce identical alerts. */
    public String signature() {
        return tsMillis + "|" + type + "|" + severity + "|" + srcIp + "|" + dstIp + "|" + dstPort + "|"
                + protocol + "|" + domain + "|" + rule + "|" + detail;
    }

    /** The multi-line console format from the project roadmap. */
    public String format() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== SECURITY ALERT ==================================================\n");
        line(sb, "Time", time());
        line(sb, "Severity", severity.name());
        line(sb, "Type", type.name());
        if (domain != null) line(sb, "Domain", domain);
        if (srcIp != null && !srcIp.equals("-")) line(sb, "Source IP", srcIp);
        if (dstIp != null && !dstIp.equals("-")) line(sb, "Destination", dstIp + (dstPort > 0 ? ":" + dstPort : ""));
        if (protocol != null && !protocol.equals("-")) line(sb, "Protocol", protocol);
        line(sb, "Rule", rule);
        if (detail != null && !detail.isEmpty()) line(sb, "Detail", detail);
        line(sb, "Status", status());
        sb.append("=====================================================================");
        return sb.toString();
    }

    private static void line(StringBuilder sb, String label, String value) {
        sb.append(String.format("%-12s: %s%n", label, value));
    }

    public static String csvHeader() {
        return "time,severity,type,protocol,source_ip,destination_ip,destination_port,domain,rule,detail,status";
    }

    public String csvLine() {
        return String.join(",", csv(time()), csv(severity.name()), csv(type.name()), csv(protocol), csv(srcIp),
                csv(dstIp), String.valueOf(dstPort), csv(domain), csv(rule), csv(detail), csv(status()));
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) return "\"" + s.replace("\"", "\"\"") + "\"";
        return s;
    }
}
