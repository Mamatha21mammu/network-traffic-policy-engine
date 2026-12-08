# Phase 5 - Intelligence and Detection

Everything is FLAGGED (alerts). Nothing is blocked.

## Install
Unzip into `src/main/java/dip/fsd/` (adds/overwrites files inside `engine/` only; `PortScanDetector.java` is used as-is).
Put `rules.example.txt` in the project root.

## Compile (PowerShell, project root)
    javac -d target/classes -cp "lib/*" src/main/java/dip/fsd/PortScanDetector.java (Get-ChildItem src/main/java/dip/fsd/engine/*.java).FullName

## Commands  (prefix: java -cp "target/classes;lib/*" dip.fsd.engine.DpiMain)
    selftest                                   45 built-in checks
    rules rules.example.txt                    validate a rules file
    analyze <file.pcap> --rules rules.example.txt [--workers N] [--alerts out.csv] [--show 20] [--top 25]
    verify  <file.pcap> --rules rules.example.txt        proves multi-thread == single-thread
    live    --rules rules.example.txt [--iface 4] [--seconds 60] [--save out.pcap] [--alerts out.csv] [--workers N]
    live    --replay <file.pcap> --speed 10 ...          same live pipeline, fed from a file (no Npcap needed)

Test traffic:  `BenchmarkMain generate 200000 p5.pcap --domains`
(contains DNS/TLS/HTTP, a port scan, 60 connection attempts to one SSH port, generated-looking names,
telnet, a listed IP, and a traffic burst).

## Rules file  (rules.example.txt)
    block-domain example.com      the domain AND all subdomains        HIGH
    block-domain *.example.com    subdomains only
    watch-domain example.org      same matching, lower severity        MEDIUM
    allow-domain mail.example.com exemption; the MOST SPECIFIC rule wins
    block-ip 203.0.113.0/24       one IP or IPv4 range; source OR destination
    block-port 23                 destination port
    block-app TikTok              application name
Rules are re-read every 2 s in `live` mode: edit the file while it runs.

## Alerts
| Type | Raised when |
|---|---|
| DOMAIN_BLOCKLIST / DOMAIN_WATCHLIST | DNS query, TLS SNI or HTTP Host matches a rule |
| BLOCKED_APP | a flow's domain belongs to a blocked application |
| BLOCKED_IP / BLOCKED_PORT | a new flow touches a listed IP / port |
| PORT_SCAN | one source probes many ports on one host (your PortScanDetector) |
| REPEATED_CONNECTIONS | 25+ SYNs from one source to the same host:port within 10 s (`--repeat N`) |
| SUSPICIOUS_DOMAIN | long, random-looking name that belongs to no known application |
| TRAFFIC_SPIKE | a second with far more packets/bytes than the usual second |

The same alert (same source, destination, protocol, rule, domain) is raised at most once per 60 s.

## How it is built
- Symmetric flow routing: A->B and B->A reach the same worker, so each worker owns its flow table,
  port-scan state and de-duplication with no locks, and results equal the single-thread run.
- Rules are an immutable snapshot swapped atomically (hot reload without stopping workers).
- All time is PACKET time, so replays are repeatable.
- LiveEngine = capture thread -> router -> batched queues -> workers; a full queue drops and COUNTS packets.

## Known limits
- A TLS ClientHello split over several TCP segments is not reassembled (SNI can be missed).
- QUIC/HTTP3, DNS-over-HTTPS and Encrypted Client Hello are invisible to this method.
- Domain/app names come from the application layer; an IP-only connection has no name.
- Heuristics can flag unusual-but-legitimate names (they are LOW severity).
