"""CLI presentation adapter over the same engine used by FastAPI."""
import argparse
import json
import sys
import threading
from pathlib import Path
from config import Config
from context import ScanContext
from output import OutputFormatter
from scanner import run_scan


def main(argv=None):
    parser = argparse.ArgumentParser(description='Subdomain discovery and attack surface inventory')
    parser.add_argument('domain')
    parser.add_argument('--config', help='JSON configuration file')
    parser.add_argument('--profile', choices=['fast', 'balanced', 'deep'])
    parser.add_argument('--quick', action='store_true', help='Alias for --profile fast')
    parser.add_argument('--threads', type=int)
    parser.add_argument('--http-timeout', type=float)
    parser.add_argument('--passive-timeout', type=float)
    parser.add_argument('--quiet', action='store_true')
    for name in ('brute', 'passive', 'http-probe', 'ssl', 'rdns', 'shodan', 'whois', 'ports'):
        parser.add_argument('--no-' + name, action='store_true')
    parser.add_argument('--output', help='Output path (.json, .ndjson, .csv, .html or .txt)')
    parser.add_argument('--json-output')
    parser.add_argument('--ndjson-output')
    args = parser.parse_args(argv)
    try:
        cfg = Config.load(args.config)
        cfg = cfg.with_profile('fast' if args.quick else (args.profile or cfg.profile))
        if args.threads is not None:
            cfg.max_workers = cfg.max_dns_workers = cfg.enrich_threads = args.threads
        if args.http_timeout is not None:
            cfg.http_timeout = args.http_timeout
        if args.passive_timeout is not None:
            cfg.source_timeout = args.passive_timeout
        for arg, field in [('brute','brute'),('passive','passive'),('http_probe','http'),('ssl','ssl'),('rdns','rdns'),('shodan','shodan'),('whois','whois'),('ports','nmap')]:
            if getattr(args, 'no_' + arg):
                setattr(cfg, 'enable_' + field, False)
        cfg.require_valid()
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    ctx = ScanContext(timeout=cfg.scan_timeout)
    thread = threading.Thread(target=run_scan, args=(args.domain,), kwargs={'cfg':cfg,'ctx':ctx})
    thread.start()
    sequence = 0
    def drain():
        nonlocal sequence
        for sequence, event in ctx.since(sequence):
            if not args.quiet and event['type'] in ('subdomain','warning','done'):
                print(json.dumps(event))
    try:
        while thread.is_alive():
            drain()
            thread.join(0.1)
    except KeyboardInterrupt:
        ctx.cancel('Interrupted from CLI')
        thread.join()
    drain()
    payload = {'domain': args.domain, **ctx.snapshot()}
    outputs = [(args.output or args.domain.replace('.', '_') + '_report.json', None),
               (args.json_output, 'json'), (args.ndjson_output, 'ndjson')]
    for path, fmt in outputs:
        if path:
            fmt = fmt or Path(path).suffix.removeprefix('.').lower()
            try:
                text, _ = OutputFormatter.export(payload, fmt)
                Path(path).write_text(text, encoding='utf-8')
            except (ValueError, OSError) as exc:
                parser.error(str(exc))
    print(f"{ctx.status}: {len(ctx.results)} host records; {ctx.reason}")
    return 1 if ctx.status == 'error' else 0

if __name__ == '__main__':
    sys.exit(main())
