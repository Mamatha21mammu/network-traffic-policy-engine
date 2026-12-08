package dip.fsd.engine;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * An immutable snapshot of all rules. Workers read it freely from many threads;
 * changing rules means building a NEW RuleSet and swapping it in (see RuleManager).
 *
 * File format, one rule per line ('#' starts a comment):
 *   block-domain  example.com      flags example.com AND every subdomain  (HIGH)
 *   block-domain  *.example.com    flags subdomains only
 *   watch-domain  example.org      same matching, lower severity          (MEDIUM)
 *   allow-domain  mail.example.com exempts a domain (the MOST SPECIFIC rule wins)
 *   block-ip      203.0.113.7      single IP, or IPv4 CIDR like 10.0.0.0/8; matches source OR destination
 *   block-port    23               destination port
 *   block-app     TikTok           application name (see AppClassifier)
 */
public final class RuleSet {

    public enum Action { ALLOW, BLOCK, WATCH }

    public record DomainMatch(Action action, String rule) { }

    private record Cidr(int net, int mask, String text) { }

    public static final RuleSet EMPTY = new RuleSet(new HashMap<>(), new HashMap<>(), new HashSet<>(),
            new ArrayList<>(), new HashSet<>(), new HashSet<>(), 0, List.of());

    private final Map<String, Action> plain;      // matches the domain itself and all subdomains
    private final Map<String, Action> wild;       // "*.x" matches subdomains only
    private final Set<String> ips;
    private final List<Cidr> cidrs;
    private final Set<Integer> ports;
    private final Set<String> apps;               // canonical app names
    private final int count;
    private final List<String> warnings;

    private RuleSet(Map<String, Action> plain, Map<String, Action> wild, Set<String> ips, List<Cidr> cidrs,
                    Set<Integer> ports, Set<String> apps, int count, List<String> warnings) {
        this.plain = plain; this.wild = wild; this.ips = ips; this.cidrs = cidrs;
        this.ports = ports; this.apps = apps; this.count = count; this.warnings = warnings;
    }

    public int count() { return count; }
    public List<String> warnings() { return warnings; }

    // ---------------------------------------------------------------- parsing

    public static RuleSet parseFile(Path path) throws IOException {
        return parse(Files.readAllLines(path, StandardCharsets.UTF_8));
    }

    public static RuleSet parse(List<String> lines) {
        Map<String, Action> plain = new HashMap<>(), wild = new HashMap<>();
        Set<String> ips = new HashSet<>(), apps = new HashSet<>();
        List<Cidr> cidrs = new ArrayList<>();
        Set<Integer> ports = new HashSet<>();
        List<String> warnings = new ArrayList<>();
        int count = 0;

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int hash = line.indexOf('#');
            if (hash >= 0) line = line.substring(0, hash);
            line = line.trim();
            if (line.isEmpty()) continue;
            String[] t = line.split("\\s+");
            String where = "line " + (i + 1) + ": ";
            if (t.length != 2) { warnings.add(where + "expected '<rule-type> <value>' -> " + line); continue; }
            String type = t[0].toLowerCase(Locale.ROOT), value = t[1];

            switch (type) {
                case "block-domain", "watch-domain", "allow-domain" -> {
                    Action a = type.startsWith("block") ? Action.BLOCK : type.startsWith("watch") ? Action.WATCH : Action.ALLOW;
                    boolean wildcard = value.startsWith("*.");
                    String d = cleanDomain(wildcard ? value.substring(2) : value);
                    if (d == null || d.indexOf('.') < 0) { warnings.add(where + "not a valid domain (needs a dot, letters/digits/-/_ only): " + value); continue; }
                    merge(wildcard ? wild : plain, d, a);
                }
                case "block-ip" -> {
                    if (value.indexOf('/') >= 0) {
                        Cidr c = parseCidr(value);
                        if (c == null) { warnings.add(where + "bad IPv4 CIDR: " + value); continue; }
                        cidrs.add(c);
                    } else {
                        String n = normalizeIp(value);
                        if (n == null) { warnings.add(where + "bad IP address: " + value); continue; }
                        ips.add(n);
                    }
                }
                case "block-port" -> {
                    try {
                        int p = Integer.parseInt(value);
                        if (p < 1 || p > 65535) throw new NumberFormatException();
                        ports.add(p);
                    } catch (NumberFormatException e) { warnings.add(where + "port must be 1-65535: " + value); continue; }
                }
                case "block-app" -> {
                    String c = AppClassifier.canonical(value);
                    if (c == null) { warnings.add(where + "unknown application '" + value + "' (known: " + AppClassifier.knownApps() + ")"); continue; }
                    apps.add(c);
                }
                default -> { warnings.add(where + "unknown rule type '" + t[0] + "'"); continue; }
            }
            count++;
        }
        return new RuleSet(plain, wild, ips, cidrs, ports, apps, count, warnings);
    }

    private static void merge(Map<String, Action> m, String key, Action a) {
        Action old = m.get(key);
        if (old == null || a.ordinal() < old.ordinal()) m.put(key, a);       // ALLOW < BLOCK < WATCH in priority
    }

    private static String cleanDomain(String s) {
        byte[] b = s.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return DomainExtractor.clean(b, 0, b.length);
    }

    private static String normalizeIp(String s) {
        if (s.indexOf(':') < 0) {
            Integer v = ipv4(s);
            return v == null ? null : ((v >>> 24) & 255) + "." + ((v >>> 16) & 255) + "." + ((v >>> 8) & 255) + "." + (v & 255);
        }
        if (!s.matches("[0-9a-fA-F:.]+")) return null;
        try { return InetAddress.getByName(s).getHostAddress(); }              // literal only, no DNS lookup
        catch (Exception e) { return null; }
    }

    private static Integer ipv4(String s) {
        String[] p = s.split("\\.", -1);
        if (p.length != 4) return null;
        int v = 0;
        for (String x : p) {
            if (x.isEmpty() || x.length() > 3) return null;
            for (int i = 0; i < x.length(); i++) if (x.charAt(i) < '0' || x.charAt(i) > '9') return null;
            int n = Integer.parseInt(x);
            if (n > 255) return null;
            v = (v << 8) | n;
        }
        return v;
    }

    private static Cidr parseCidr(String s) {
        int slash = s.indexOf('/');
        Integer ip = ipv4(s.substring(0, slash));
        if (ip == null) return null;
        try {
            int bits = Integer.parseInt(s.substring(slash + 1));
            if (bits < 0 || bits > 32) return null;
            int mask = bits == 0 ? 0 : -1 << (32 - bits);
            return new Cidr(ip & mask, mask, s);
        } catch (NumberFormatException e) { return null; }
    }

    // ---------------------------------------------------------------- matching

    /**
     * Longest (most specific) matching rule wins; on a tie ALLOW beats BLOCK beats WATCH.
     * Matching is on whole labels: "bad.com" matches "www.bad.com" but not "notbad.com".
     */
    public DomainMatch matchDomain(String domain) {
        if (domain == null || (plain.isEmpty() && wild.isEmpty())) return null;
        int start = 0;
        while (true) {
            String suffix = start == 0 ? domain : domain.substring(start);
            Action p = plain.get(suffix);
            Action w = start == 0 ? null : wild.get(suffix);                   // wildcard never matches the bare domain
            if (p != null || w != null) {
                boolean useWild = p == null || (w != null && w.ordinal() < p.ordinal());
                return new DomainMatch(useWild ? w : p, (useWild ? "*." : "") + suffix);
            }
            int dot = domain.indexOf('.', start);
            if (dot < 0) return null;
            start = dot + 1;
        }
    }

    /** @return the matching rule text for this IP, or null. */
    public String matchIp(String ip) {
        if (ips.isEmpty() && cidrs.isEmpty()) return null;
        if (ips.contains(ip)) return ip;
        if (!cidrs.isEmpty() && ip.indexOf(':') < 0) {
            Integer v = ipv4(ip);
            if (v != null) for (Cidr c : cidrs) if ((v & c.mask) == c.net) return c.text;
        }
        return null;
    }

    public boolean portBlocked(int port) { return !ports.isEmpty() && ports.contains(port); }

    public boolean appBlocked(String app) { return app != null && !apps.isEmpty() && apps.contains(app); }

    public String summary() {
        int dom = plain.size() + wild.size();
        return count + " rules (" + dom + " domain, " + (ips.size() + cidrs.size()) + " IP, "
                + ports.size() + " port, " + apps.size() + " app)";
    }
}
