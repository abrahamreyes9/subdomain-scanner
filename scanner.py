"""One bounded, incremental scheduler for web and CLI scans."""
import copy
import logging
import time
from collections import deque
from functools import cache
from concurrent.futures import FIRST_COMPLETED, wait
from dataclasses import replace

from config import Config
from context import ScanContext
import recon
import runtime as rt
from subdomain_enum import (COMMON_SUBDOMAINS, collect_dns_records, dns_records,
                            generate_permutations, _parse_org)

log = logging.getLogger(__name__)


def _ips(evidence):
    return set(evidence.get("addresses", [])) | set(evidence.get("non_public", []))


def run_scan(domain, q=None, max_workers=None, enrich_threads=None, shodan_key=None,
             cfg=None, ctx=None, initial=None, callback=None):
    ctx = ctx or ScanContext(q)
    pools = []
    futures = {}
    runtime = None
    status, reason = "complete", ""
    cfg_given = cfg is not None
    try:
        cfg = replace(cfg) if cfg is not None else Config.load()
        if not cfg_given:
            cfg = cfg.with_profile(cfg.profile)
        if max_workers is not None:
            cfg.max_workers = cfg.max_dns_workers = max_workers
        if enrich_threads is not None:
            cfg.enrich_threads = enrich_threads
        if shodan_key is not None:
            cfg.shodan_key = shodan_key
        cfg.require_valid()
        domain = rt.validate_domain(domain)
        ctx.deadline = ctx.started + cfg.scan_timeout
        runtime = rt.Runtime(cfg, ctx)
        log.info("Effective scan configuration: %s", cfg.public_dict())
        ctx.emit({"type": "config", "data": cfg.public_dict()})
        ctx.emit({"type": "phase", "phase": "passive", "message": "Discovering, resolving, and enriching results as they arrive..."})
        source_pool = rt.ContextExecutor(max_workers=10, thread_name_prefix="sources")
        dns_pool = rt.ContextExecutor(max_workers=min(cfg.max_workers, cfg.max_dns_workers), thread_name_prefix="dns")
        enrich_pool = rt.ContextExecutor(max_workers=cfg.enrich_threads, thread_name_prefix="enrich")
        port_pool = rt.ContextExecutor(max_workers=1, thread_name_prefix="ports")
        pools = [source_pool, dns_pool, enrich_pool, port_pool]
        candidates, hosts, ip_data, ip_hosts = {}, {}, {}, {}
        candidate_queue, work, port_queue = deque(), deque(), deque()
        pending_dns = pending_enrich = pending_ports = 0
        source_count = 0
        wildcard_ips = set()
        wildcard_done = initial is not None
        permutations_added = initial is not None
        brute_added = initial is not None
        last_port_flush = time.monotonic()
        resolved_count = 0
        incomplete = False
        first_result = None
        dns_window = min(cfg.max_workers, cfg.max_dns_workers) * cfg.pending_multiplier
        enrich_window = cfg.enrich_threads * cfg.pending_multiplier

        def submit(pool, kind, key, fn, args=(), budget=None):
            started = time.monotonic()
            future = pool.submit(runtime.call, fn, *args, budget=budget)
            futures[future] = (kind, key, started)
            return future

        def source(key, fn, *args):
            nonlocal source_count
            source_count += 1
            submit(source_pool, "source", key, fn, args, cfg.source_timeout)

        def publish(host):
            nonlocal first_result
            data = hosts[host]
            active, historical, methods = set(), set(), set()
            per_ip = {}
            shodan = {}
            for ip in data.get("addresses", []):
                value = ip_data.get(ip, {})
                per_ip[ip] = value
                active.update(value.get("ports") or [])
                active.update(value.get("tcp") or [])
                historical.update(value.get("shodan", {}).get("ports") or [])
                for field, v in value.get("shodan", {}).items():
                    if isinstance(v, list):
                        shodan[field] = sorted(set(shodan.get(field, []) + v))
                    else:
                        shodan[field] = v
            for label, port in (("http", 80), ("https", 443), ("http8080", 8080)):
                if data.get("http", {}).get(label, {}).get("status"):
                    active.add(port)
                    methods.add(label)
            methods.update(f"tcp:{p}" for p in active)
            if data.get("ping"):
                methods.add("ping")
            if data.get("addresses") or data.get("non_public"):
                methods.add("dns")
            primary = ip_data.get(data.get("ip"), {})
            info = primary.get("info", {})
            asn, org = _parse_org(info)
            data.update(asn=asn, org=org, country=info.get("country", ""), cidr=info.get("network", ""),
                        rdns=primary.get("rdns", ""), info=info,
                        ports=sorted(active), historical_ports=sorted(historical), shodan=shodan,
                        ip_details=copy.deepcopy(per_ip),
                        accessibility={"status": "confirmed" if active or data.get("ping") else "detected",
                                       "methods": sorted(methods), "dns_confirmed": bool(data.get("addresses") or data.get("non_public"))})
            data["version"] = data.get("version", 0) + 1
            ctx.emit({"type": "enriched", **data})
            if first_result is None:
                first_result = time.monotonic() - ctx.started
                ctx.metrics["first_result_seconds"] = round(first_result, 3)
            if callback:
                callback(host, copy.deepcopy(data))

        def dns_done():
            ctx.inc_done()
            if ctx.completed % 50 == 0:
                ctx.emit({"type": "progress", "phase": "resolve", "done": ctx.completed,
                          "total": len(candidates), "found": resolved_count})

        def emit_discovery(host):
            data = hosts[host]
            srcs = candidates.get(host, ["provided"])
            data["sources"] = srcs
            ctx.emit({"type": "subdomain", "host": host, "ip": data.get("ip", ""),
                      "addresses": data.get("addresses", []), "source": srcs[0], "sources": srcs,
                      "wildcard": data.get("wildcard", False)})

        def add_candidate(host, src):
            nonlocal incomplete
            try:
                host = rt.validate_domain(host)
            except (ValueError, UnicodeError):
                return
            if host != domain and not host.endswith("." + domain):
                return
            if host in candidates:
                if src not in candidates[host]:
                    candidates[host].append(src)
                    if host in hosts:
                        emit_discovery(host)
                return
            if len(candidates) >= cfg.max_candidates:
                incomplete = True
                return
            candidates[host] = [src]
            candidate_queue.append(host)

        def add_host(host, evidence):
            nonlocal resolved_count
            ips = evidence.get("addresses", [])
            chain = evidence.get("cname_chain", [])
            if not ips and not chain and not evidence.get("non_public"):
                return
            resolved_count += bool(ips)
            hosts[host] = {"host": host, "ip": ips[0] if ips else "", **evidence,
                           "http": {}, "ssl": {}, "errors": {}, "sources": candidates[host],
                           "wildcard": bool(_ips(evidence) & wildcard_ips),
                           "takeover": recon.check_takeover(host, evidence=evidence)}
            emit_discovery(host)
            publish(host)
            if not ips:
                return
            for ip in ips:
                ip_hosts.setdefault(ip, set()).add(host)
                if ip in ip_data:
                    continue
                ip_data[ip] = {"observed_at": time.time()}
                if cfg.enable_ip_info:
                    work.append(("ip", (ip, "info"), recon.get_ip_info, (ip,)))
                if cfg.enable_rdns:
                    work.append(("ip", (ip, "rdns"), recon.fast_reverse_dns, (ip,)))
                if cfg.enable_shodan:
                    work.append(("ip", (ip, "shodan"), recon.get_shodan_internetdb, (ip, cfg.http_timeout)))
                    if cfg.shodan_key:
                        work.append(("ip", (ip, "shodan_paid"), recon.get_paid_shodan, (ip,)))
                if cfg.enable_tcp:
                    for port in ((22, 8443) if cfg.enable_http else (80, 443, 8080, 8443, 22)):
                        work.append(("tcp", (ip, port), recon.tcp_check, (ip, port, cfg.http_timeout)))
                if cfg.enable_nmap:
                    port_queue.append(ip)
            if cfg.enable_http:
                for scheme, port in (("https", 443), ("http", 80), ("http", 8080)):
                    work.append(("http", (host, f"{scheme}:{port}"), recon.probe, (host, scheme, port, cfg.http_timeout)))
            if cfg.enable_ssl:
                work.append(("host", (host, "ssl"), recon.get_ssl_cert_info, (host, cfg.http_timeout)))
            if cfg.enable_ping:
                work.append(("host", (host, "ping"), recon.ping_host, (host,)))

        if initial is None:
            # The apex is part of the attack surface and appears in no source's output.
            add_candidate(domain, "apex")
            source("ns", recon.get_nameservers, domain)
            source("dns", dns_records, domain)
            source("dns_detail", collect_dns_records, domain)
            source("wildcard", recon.detect_wildcard, domain)
            if cfg.enable_whois:
                source("whois", recon.fetch_whois, domain)
            if cfg.enable_passive:
                for name, fn in (("crtsh", recon.fetch_crtsh), ("hackertarget", recon.fetch_hackertarget), ("alienvault", recon.fetch_alienvault)):
                    source(name, fn, domain)
                if cfg.enable_wayback:
                    source("wayback", recon.fetch_wayback, domain, cfg.max_wayback, cfg.wayback_delay)
        else:
            for host, ip in initial.items():
                candidates[host] = ["provided"]
                ips = ip if isinstance(ip, list) else [ip]
                for address in ips:
                    rt.allowed_ip(address)
                add_host(host, {"addresses": ips, "cname_chain": []})

        while True:
            ctx.check()
            if wildcard_done and not brute_added:
                brute_added = True
                if cfg.enable_brute:
                    for word in dict.fromkeys(COMMON_SUBDOMAINS):
                        add_candidate(f"{word}.{domain}", "brute")
            if source_count == 0 and not permutations_added:
                permutations_added = True
                seeds = {h for h, sources in candidates.items() if any(s != "brute" for s in sources)}
                if cfg.enable_permutations:
                    for host in generate_permutations(seeds, domain, cfg.max_permutations,
                            cfg.high_value_suffixes, cfg.low_value_suffixes, cfg.permutation_separators,
                            enable_markov=cfg.enable_markov, max_markov_candidates=cfg.max_markov_candidates):
                        add_candidate(host, "permutation")
            while candidate_queue and pending_dns < dns_window and len(work) < enrich_window * 2:
                host = candidate_queue.popleft()
                submit(dns_pool, "dns", host, rt.dns_evidence, (host,), cfg.host_timeout)
                pending_dns += 1
            while work and pending_enrich < enrich_window:
                kind, key, fn, args = work.popleft()
                submit(enrich_pool, kind, key, fn, args, cfg.host_timeout)
                pending_enrich += 1
            if port_queue and pending_ports == 0 and (len(port_queue) >= cfg.nmap_batch_size or time.monotonic() - last_port_flush > 0.25 or not candidate_queue):
                size = cfg.nmap_batch_size if shutil_nmap() else 1
                group = [port_queue.popleft() for _ in range(min(size, len(port_queue)))]
                submit(port_pool, "ports", group, recon.nmap_scan_ips, (group, cfg.nmap_top_ports, cfg.nmap_timeout), cfg.nmap_timeout * 2 + 10)
                pending_ports += 1
                last_port_flush = time.monotonic()
            if not futures and not candidate_queue and not work and not port_queue:
                break
            if not futures:
                continue
            done, _ = wait(futures, timeout=0.05, return_when=FIRST_COMPLETED)
            for future in done:
                kind, key, started = futures.pop(future)
                if kind == "source":
                    source_count -= 1
                elif kind == "dns":
                    pending_dns -= 1
                elif kind == "ports":
                    pending_ports -= 1
                else:
                    pending_enrich -= 1
                try:
                    result = future.result()
                except Exception as exc:
                    if kind == "source":
                        incomplete = True
                        ctx.emit({"type": "warning", "message": f"{key} incomplete ({type(exc).__name__})"})
                        ctx.metrics.setdefault("sources", {})[key] = {"seconds": round(time.monotonic() - started, 3), "status": "incomplete"}
                        if key == "wildcard":
                            wildcard_done = True
                    elif kind == "dns":
                        runtime.count("dns_failures")
                        # Failed lookups of pure guesses say nothing about completeness.
                        if set(candidates[key]) - {"brute", "permutation"}:
                            incomplete = True
                        dns_done()
                    elif kind == "ports":
                        incomplete = True
                        for ip in key:
                            ip_data[ip]["port_status"] = "incomplete"
                            for h in ip_hosts[ip]:
                                publish(h)
                    else:
                        owner, field = key
                        if kind in ("ip", "tcp"):
                            ip_data[owner].setdefault("errors", {})[str(field)] = type(exc).__name__
                            for h in ip_hosts[owner]:
                                publish(h)
                        else:
                            hosts[owner]["errors"][field] = type(exc).__name__
                            publish(owner)
                    continue
                if kind == "source":
                    ctx.metrics.setdefault("sources", {})[key] = {"seconds": round(time.monotonic() - started, 3), "status": "complete"}
                    if key == "ns":
                        if result and cfg.enable_axfr:
                            source("axfr", recon.attempt_zone_transfer, domain, result)
                        if result and cfg.enable_nsec_walk:
                            source("nsec", recon.attempt_nsec_walk, domain, result)
                    elif key == "whois":
                        ctx.emit({"type": "whois", "data": result})
                    elif key == "dns_detail":
                        ctx.emit({"type": "dns", "data": result})
                    elif key == "wildcard":
                        wildcard_done = True
                        wildcard_ips = result
                        for h, data in hosts.items():
                            if _ips(data) & wildcard_ips:
                                data["wildcard"] = True
                                publish(h)
                    else:
                        for host in sorted(result):
                            add_candidate(host, key)
                elif kind == "dns":
                    # Preserve passive names that share wildcard addresses. Pure guesses
                    # are retained as DNS evidence, without expensive host enrichment.
                    if wildcard_ips and _ips(result) & wildcard_ips and set(candidates[key]) <= {"brute", "permutation"}:
                        runtime.count("wildcard_candidates")
                        dns_done()
                        continue
                    add_host(key, result)
                    dns_done()
                elif kind == "ports":
                    for ip in key:
                        ports = result.get(ip)
                        ip_data[ip].update(ports=ports or [], port_status="complete" if ports is not None else "incomplete", port_source="nmap" if shutil_nmap() else "socket")
                        incomplete |= ports is None
                        for h in ip_hosts[ip]:
                            publish(h)
                elif kind in ("ip", "tcp"):
                    ip, field = key
                    if kind == "tcp":
                        if result is not None:
                            ip_data[ip].setdefault("tcp", []).append(result)
                    elif field == "shodan_paid":
                        existing = ip_data[ip].setdefault("shodan", {})
                        for name, value in result.items():
                            if isinstance(value, list):
                                existing[name] = sorted(set(existing.get(name, []) + value))
                            else:
                                existing[name] = value
                        existing["paid_enriched"] = True
                    elif field == "shodan":
                        existing = ip_data[ip].get("shodan", {})
                        ip_data[ip][field] = {**result, **existing}
                    else:
                        ip_data[ip][field] = result
                    for h in ip_hosts[ip]:
                        publish(h)
                elif kind == "http":
                    host, _ = key
                    label, entry = result
                    body = entry.pop("_body", "")
                    hosts[host]["http"][label] = entry
                    finding = recon.check_takeover(host, evidence=hosts[host], body=body)
                    if finding:
                        hosts[host]["takeover"] = finding
                    publish(host)
                elif kind == "host":
                    host, field = key
                    hosts[host][field] = result
                    publish(host)
        ctx.emit({"type": "progress", "phase": "resolve", "done": ctx.completed,
                  "total": len(candidates), "found": resolved_count})
        ctx.metrics.update(runtime.metrics)
        ctx.metrics.update(candidates=len(candidates), resolved=resolved_count, unique_ips=len(ip_data))
        if incomplete:
            status, reason = "partial", "Some sources or port batches were incomplete, or the candidate budget was reached."
    except InterruptedError:
        status, reason = "cancelled", ctx.reason
    except TimeoutError:
        status, reason = "partial", "Scan deadline reached; completed results retained."
    except Exception as exc:
        log.exception("Scan failed")
        status, reason = "error", f"Scan failed ({type(exc).__name__}): {exc}" if isinstance(exc, ValueError) else f"Scan failed ({type(exc).__name__})"
    finally:
        if runtime:
            ctx.metrics.update(runtime.metrics)
        if status != "complete":
            ctx.cancel(reason)
        for future in futures:
            future.cancel()
        # Operation deadlines and cancellation close network sockets and subprocesses.
        # Do not block the terminal event on workers that are winding down.
        for pool in pools:
            pool.shutdown(wait=False, cancel_futures=True)
        ctx.finish(status, reason)
        # Keep the admission slot until the cancelled operations have actually exited.
        # Terminal SSE delivery is independent of this cleanup.
        for pool in pools:
            pool.shutdown(wait=True, cancel_futures=True)
    return ctx


@cache
def shutil_nmap():
    """Whether nmap is installed. Looked up once: the scheduler asks per batch."""
    import shutil
    return shutil.which("nmap")


def enrich_existing(resolved, cfg, callback=None):
    if not resolved:
        return {}
    host = next(iter(resolved))
    # The supplied hosts may span domains; their suffix is not used for discovery.
    domain = host.split(".", 1)[-1]
    ctx = run_scan(domain, cfg=cfg, initial=resolved, callback=callback)
    return ctx.results
