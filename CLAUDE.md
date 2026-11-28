# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**SubDomainScout** — a subdomain reconnaissance web app and CLI. It discovers subdomains from passive OSINT sources and active techniques (DNS brute-force, AXFR, NSEC walk), then enriches each host with IP/ASN, HTTP, TLS, port and takeover evidence. It is **not** passive-only: it sends traffic to the target.

All code lives at the repository root; there is no `webapp/` directory.

## Build & Run

```bash
source .venv/Scripts/activate       # Windows Git Bash
pip install -r requirements.txt

python main.py                      # dev server → http://localhost:8000
python cli.py example.com --profile fast --output report.html

pip install -r requirements-dev.txt
python -m unittest discover -s tests -t . -v

docker build -t scanner . && docker run -p 8000:8000 scanner
```

Configuration comes from `Config` fields as uppercase environment variables, a JSON file via `SCANNER_CONFIG`/`--config`, or `.env` (loaded automatically). Values are type-checked and validated at startup — an invalid value raises rather than being ignored.

## Architecture

One scheduler serves both the API and the CLI. Discovery, DNS resolution and enrichment overlap against bounded queues; results are versioned and patched incrementally rather than emitted once at the end.

```
sources ─┐
         ├─► candidate queue ─► DNS evidence ─┬─► host work (HTTP/TLS/takeover) ─┐
zone ────┘       (bounded)                    └─► unique-IP work (info/PTR/       ├─► versioned results ─► SSE
                                                  Shodan/TCP/nmap batches) ───────┘
```

**Modules**

- **main.py** — FastAPI: `GET /`, `GET /healthz`, `POST /api/scan`, `POST /api/scan/{id}/cancel`, `GET /api/scan/{id}`, `GET /api/scan/{id}/export`, `GET /api/stream/{id}`. Bounded admission (`max_active_scans`), per-scan ownership cookie, optional `X-API-Key`, replayable SSE with heartbeats. Refuses to start unless `WEB_CONCURRENCY` is 1: job state is process-local.
- **scanner.py** — `run_scan`: the single scheduler. Bounded submission windows, per-stage deadlines, incremental `publish()` per host, unique-IP work map, batched nmap, terminal status of `complete`/`partial`/`cancelled`/`error`.
- **recon.py** — network adapters: passive sources, AXFR/NSEC, RDAP, TLS, ports, Shodan, takeover. No scheduling, no formatting.
- **network.py** — HTTP client: capped streamed bodies, single decode, per-hop address validation, connections pinned to the validated IP, socket watchdog enforcing deadlines and cancellation.
- **runtime.py** — cancellation/deadline context (contextvars), `ContextExecutor`, single-flight `TTLCache`, shared rate-limited resolver, domain and address policy.
- **config.py** — typed `Config` dataclass, env/JSON loading, validation, `fast`/`balanced`/`deep` profiles, `public_dict()` that omits secrets.
- **context.py** — `ScanContext`: thread-safe results, bounded replayable event history, snapshot/`since(seq)`, cancellation, metrics.
- **subdomain_enum.py** — pure helpers: candidate generation (suffix + Markov), built-in wordlist, tech/takeover fingerprints, nmap XML parsing, zone-record report (MX/NS/TXT/SOA/DMARC/SPF). Its `main()` delegates to `cli.py`.
- **output.py** — `OutputFormatter`: JSON/NDJSON/CSV/HTML/TXT, shared by API, CLI and browser downloads.
- **cli.py** — argparse presentation over the same engine.
- **static/index.html** + **static/app.js** — SPA consuming the SSE stream; rows are patched per event version and batched per animation frame.

**SSE event types:** `config`, `phase`, `progress`, `subdomain`, `enriched`, `dns`, `whois`, `warning`, `snapshot`, `done`. Every emitted type must be handled in `app.js` — `FrontendTests.test_every_emitted_event_type_is_handled` enforces this.

## Conventions

- Network calls go through `network.get` / `recon`, never `requests` directly: only that path enforces body caps, deadlines and address policy.
- Anything that can block must call `runtime.check()` (or use `runtime.pause`/`slot`) so cancellation and deadlines propagate.
- Per-IP work belongs in the unique-IP map in `scanner.add_host`; per-host work (HTTP, TLS, CNAME) stays host-scoped.
- Results are patched, not replaced: bump `version` and re-`publish()` rather than waiting for a stage to finish.
- Tests must not touch the public internet; use the local HTTP fixture or patch `recon`/`runtime` entry points.

## Deployment

Docker image (installs `nmap`, non-root, `/healthz`). `fly.toml` is checked in; the image also runs on Railway or any container host. One process only until job state moves to shared storage.
