# Subdomain Scanner

An attacker's view of your external attack surface: discover every subdomain of a domain, then enrich each one with hosting, service, certificate, port and takeover evidence — streamed to the browser as results arrive.

## Why I Built This

Traditional attack surface tools are either expensive enterprise platforms or take days to set up. I wanted something I could point at a domain and immediately see what an attacker sees: all subdomains, what's running on them, who hosts them, and how they're configured.

The goal: **know your attack surface before an attacker does.**

Since the initial build, the scope has grown beyond discovery. The tool evaluates subdomain takeover exposure, email authentication posture, certificate expiry risk, and what adversaries already see in Shodan.

> **This tool sends traffic to the target.** Passive OSINT sources do most of the discovery, but the scanner also brute-forces DNS names, attempts zone transfers, requests HTTP/HTTPS pages, opens TCP connections, reads TLS certificates and runs nmap. Use it only against domains you own or are explicitly authorised to assess. A reduced-contact run is described under [Profiles](#profiles), but no profile is passive-only.

---

## What It Does

Discovery, resolution and enrichment run concurrently against a bounded work queue. A host appears in the UI as soon as its DNS evidence exists, and its row is patched in place as ports, certificates, HTTP responses and IP intelligence arrive — a slow source or a long nmap batch never holds back finished results.

### Discovery Sources

| Source | What it finds |
|---|---|
| **Certificate Transparency (crt.sh)** | Every subdomain that has ever had a TLS certificate issued — historical records expose decommissioned and staging assets attackers still target |
| **AlienVault OTX** | Passive DNS from a global threat-intelligence feed |
| **HackerTarget** | Passive DNS dataset aggregated from public sources |
| **Wayback Machine (CDX API)** | URLs crawled by the Internet Archive — often exposes forgotten admin panels and dev endpoints no longer linked anywhere |
| **DNS Zone Transfer (AXFR)** | Full zone dump if a nameserver is misconfigured — a critical finding in its own right |
| **DNSSEC NSEC Walk** | Enumerates signed zone labels when DNSSEC is enabled without NSEC3 |
| **DNS Records (NS / MX / TXT / SRV)** | 20 SRV service types (LDAP, Kerberos, SMTP, SIP, XMPP, …) plus NS, MX and SPF `include:` targets |
| **Brute-force** | 338 common prefixes across 14 categories (web, API, DevOps, databases, security appliances, monitoring, e-commerce, support), resolved against live DNS |
| **Smart Permutations** | Variants of already-discovered prefixes using high/low-value suffixes plus a seeded Markov character model trained on the target's own naming patterns |

Discovery is bounded: `max_candidates` caps the candidate set, `max_permutations` and `max_markov_candidates` cap generation, and every source runs under `source_timeout`. A source that fails or times out marks the scan **partial** and names itself in the activity log rather than failing the run.

### Enrichment

**Host intelligence**
- Every A and AAAA address (not just the first), full CNAME chain, reverse DNS
- ASN, organisation, CIDR and country via ipinfo.io

**Service and HTTP probing**
- HTTPS:443, HTTP:80, HTTP:8080 — status, server header, page title, redirect chain and final URL
- Technology fingerprinting across 28 patterns (server and framework headers, page-body signals), matched case-insensitively
- Response bodies are streamed with a byte cap (`max_body_bytes`, 64 KiB by default) and decoded once; truncation is recorded on the result

**TLS certificates**
- Common Name, organisation, SANs, expiry date and days remaining
- The certificate is parsed independently of trust validation, so **expired and untrusted certificates are still reported** instead of disappearing
- Severity tiers: CRITICAL (expired or ≤7 days), HIGH (≤30), MEDIUM (≤90), LOW (≤180)

**Ports**
- nmap TCP connect (`-sT`, no root), `--top-ports N`, `-T4`, `-n`, XML parsed per host, batched over unique IPs
- Socket fallback when nmap is absent (22-port list, capped by `nmap_top_ports`)
- Active ports (this scan) and historical Shodan ports are reported as separate fields, never merged

**Accessibility verification**
- Derived from checks that actually ran: HTTP/HTTPS responses, TCP connects, open nmap ports, optional ICMP, DNS evidence
- Each host is **Confirmed Online** (something answered) or **Detected** (DNS resolves, nothing answered)

**Subdomain takeover**
- Full CNAME chains matched on DNS-label boundaries against 32 fingerprints covering 27 services
- Findings are labelled by evidence: `dangling_cname` (no terminal address) or `provider_error_page` (fingerprint seen in the fetched body). Both are reported as *suspected*, never as verified claimability
- Hosts with no A record are still checked, which is where dangling CNAMEs actually live

**Shodan**
- Free InternetDB (no key): open ports, CPEs, hostnames, tags, CVE identifiers per IP
- Optional API key: org, OS, hostnames, tags, vulns, merged field-by-field into the InternetDB record

IP-only work (metadata, reverse DNS, Shodan, ports) is scheduled **once per unique IP** and shared by every hostname on it. Concurrent misses are coalesced by a single-flight TTL cache, so eight hostnames on one IP produce one HTTP request, and a transient failure is never cached as a result.

---

## DNS Intelligence

- **MX** — mail hosts with preference, IP, rDNS, ASN, CIDR, country
- **NS** — authoritative nameservers with the same enrichment plus an SSH banner grab
- **SRV** — 20 service types queried in parallel
- **TXT** — SPF includes, DKIM selectors and verification tokens for 62 recognised vendors
- **SOA** — primary NS, hostmaster, serial, refresh/retry/expire
- **SPF** — policy strength (`+all` … `-all`), authorised ranges and includes, risk-scored
- **DMARC** — policy mode, RUA, percentage, risk-scored. A missing or `p=none` record means spoofed mail passes authentication in most clients

These queries share the scan's cached resolver, so the report costs no extra lookups over discovery.

---

## Interface

The single-page app streams sequenced events over SSE and renders incrementally:

- **Live discovery table** — hosts appear with source attribution badges as they resolve
- **Attack surface tables** — confirmed and detected hosts, paginated at 100 rows, each row patched in place when new evidence lands (batched to one animation frame)
- **Threat dashboard** — takeover findings, certificate expiry tiers, per-source breakdown, confirmed vs detected counts
- **Email security, certificate and software panels**
- **Cancel** stops the run server-side and keeps everything found so far
- Reconnecting resumes from the last event id; a mid-scan refresh replays a snapshot rather than starting over

Terminal states are distinct: `complete`, `partial`, `cancelled` and `error` are shown as themselves — a failed scan is never presented as a successful one.

---

## Outputs

`GET /api/scan/{id}/export?format=…` returns the same canonical result set as:

| Format | Contents |
|---|---|
| `json` | Full payload: results, discoveries, DNS records, registration data, metrics, warnings |
| `ndjson` | One metadata line followed by one line per host |
| `csv` | Flattened host rows, with spreadsheet formula prefixes neutralised |
| `html` | Standalone report with sortable tables and the full JSON embedded for re-export |
| `txt` | Header plus the JSON payload |

The browser's download buttons and the CLI's `--output` use these same formatters, so exports match regardless of where they came from.

---

## Running Locally

```bash
python -m venv .venv
source .venv/Scripts/activate          # Windows Git Bash; use .venv/bin/activate elsewhere
pip install -r requirements.txt

python main.py                         # → http://localhost:8000
```

Enter a domain, pick a profile, and click **Scan**.

### CLI

The CLI drives the same engine as the web API:

```bash
python cli.py example.com --profile fast --output example_report.html
python cli.py example.com --no-ports --no-shodan --threads 64 --json-output out.json
```

`--quick` is an alias for `--profile fast`. `Ctrl+C` cancels the scan and still writes the results collected so far.

### Tests

```bash
pip install -r requirements-dev.txt
python -m unittest discover -s tests -t . -v
```

The suite covers scheduling behaviour (early results despite slow sources or blocked nmap, shared per-IP work, cancellation), transport limits (capped bodies, absolute deadlines, private-address and redirect policy), the HTTP API (admission, ownership, replay, exports), the CLI, and the browser event contract. No test touches the public internet.

---

## Configuration

Every field of `Config` (see [config.py](config.py)) can be set by an uppercase environment variable or a JSON file named by `SCANNER_CONFIG` / `--config`. Values are type-checked and validated at startup; an invalid value fails the request with an explicit message instead of being silently ignored. The effective non-secret configuration is logged and sent to the browser as the first event.

| Setting | Default | Effect |
|---|---|---|
| `MAX_WORKERS`, `MAX_DNS_WORKERS` | 100 | DNS resolution concurrency |
| `ENRICH_THREADS` | 64 | Host/IP enrichment concurrency |
| `MAX_HTTP_WORKERS` | 32 | Ceiling on simultaneous outbound HTTP/TCP work |
| `PENDING_MULTIPLIER` | 2 | Outstanding tasks per worker before submission pauses |
| `HTTP_TIMEOUT`, `CONNECT_TIMEOUT` | 3.0 / 1.5 | Per-request read and connect budgets |
| `HOST_TIMEOUT`, `SOURCE_TIMEOUT`, `SCAN_TIMEOUT` | 15 / 25 / 300 | Whole-operation deadlines |
| `MAX_BODY_BYTES` | 65536 | Decoded response cap for target pages |
| `MAX_ACTIVE_SCANS` | 1 | Concurrent scans admitted by the API |
| `ALLOW_PRIVATE_TARGETS` | false | Permit scanning of private/loopback addresses |
| `API_KEY` | _unset_ | When set, `X-API-Key` is required to start a scan |
| `REQUIRE_API_KEY` | false | Refuse to start unless `API_KEY` is set (enabled in `fly.toml`; run `fly secrets set API_KEY=...`) |
| `SHODAN_API_KEY` | _unset_ | Enables paid Shodan enrichment |
| `ENABLE_*` | mostly true | Per-feature switches (`NMAP`, `WAYBACK`, `NSEC_WALK`, `BRUTE`, `PERMUTATIONS`, `MARKOV`, `HTTP`, `SSL`, `RDNS`, `SHODAN`, `IP_INFO`, `TCP`, `PING`, `WHOIS`, `AXFR`, `PASSIVE`, `TECH_FINGERPRINT`) |

A `.env` file in the project directory is loaded automatically.

### Profiles

| Profile | Behaviour |
|---|---|
| `fast` | No nmap, no NSEC walk, no Wayback; permutations capped at 1,000 |
| `balanced` (default) | Everything enabled at the documented budgets |
| `deep` | Longer source (≥60s) and scan (≥900s) budgets |

Profiles trade coverage for time; `fast` will find fewer names and no active port inventory.

---

## Architecture

```
discovery sources ─┐
                   ├─► candidate queue ─► DNS evidence ─┬─► host work: HTTP / TLS / takeover ─┐
zone + WHOIS ──────┘        (bounded)                   └─► unique-IP work: info / PTR /      ├─► versioned
                                                            Shodan / TCP / nmap batches ──────┘   results ─► SSE
```

| Module | Responsibility |
|---|---|
| [main.py](main.py) | FastAPI surface: start, snapshot, cancel, export, replayable SSE, admission and ownership |
| [scanner.py](scanner.py) | The one scheduler used by both the API and the CLI |
| [recon.py](recon.py) | Network adapters: sources, DNS techniques, TLS, ports, Shodan, takeover |
| [network.py](network.py) | HTTP client with capped bodies, pinned destination addresses and per-hop address policy |
| [runtime.py](runtime.py) | Cancellation, deadlines, rate limits, single-flight TTL caches, shared resolver |
| [config.py](config.py) | Typed, validated configuration and profiles |
| [context.py](context.py) | Thread-safe result state with bounded, replayable event history |
| [subdomain_enum.py](subdomain_enum.py) | Candidate generation, fingerprints, zone-record reporting |
| [output.py](output.py) | Canonical exporters shared by the API, CLI and browser |
| [cli.py](cli.py) | Command-line presentation over the same engine |

**Safety boundaries.** Resolved addresses are validated before connection and again on every redirect hop, and requests connect to the validated address rather than re-resolving — non-public targets are refused unless `ALLOW_PRIVATE_TARGETS` is set. Scans carry a deadline and a cancellation token through every stage; a disconnected browser cancels its scan after a short grace period. Start requests can require an API key, and each scan is bound to the session that created it.

---

## Deployment

```bash
docker build -t scanner .
docker run -p 8000:8000 --env-file .env scanner
```

The image installs `nmap`, runs as a non-root user and exposes `/healthz`. A [fly.toml](fly.toml) is checked in for Fly.io; the same image runs unchanged on Railway or any container host.

**Run one process.** Scan jobs, events and results live in process memory, so a second worker or replica would answer `/api/stream` from a process that never started the scan. The app refuses to start when `WEB_CONCURRENCY` is not 1. Distributing workers requires moving job ownership and events into shared storage first.

---

## Disclaimer

This tool performs active checks against the target as described above. Use it responsibly and only against domains you own or have explicit written permission to assess.
