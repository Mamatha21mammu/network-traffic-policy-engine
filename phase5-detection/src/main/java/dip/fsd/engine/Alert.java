package dip.fsd.engine;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;

/** One security finding. Phase 5 only FLAGS traffic; blocking can come later. */
public record Alert(long tsMillis, Type type, Severity severity, String srcIp, String dstIp, int dstPort,
                    String protocol, String domain, String rule, String detail) {

    public enum Severity { LOW, MEDIUM, HIGH }

    public enum Type {
        DOMAIN_BLOCKLIST, DOMAIN_WATCHLIST, BLOCKED_APP, BLOCKED_IP, BLOCKED_PORT,
        PORT_SCAN, REPEATED_CONNECTIONS, SUSPICIOUS_DOMAIN, TRAFFIC_SPIKE
    }

    public static final String STATUS = "FLAGGED";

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
        line(sb, "Status", STATUS);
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
                csv(dstIp), String.valueOf(dstPort), csv(domain), csv(rule), csv(detail), csv(STATUS));
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) return "\"" + s.replace("\"", "\"\"") + "\"";
        return s;
    }
}
