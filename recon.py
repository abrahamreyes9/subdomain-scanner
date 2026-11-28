"""Network adapters. Scheduling and report formatting live outside this module."""
import ipaddress
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlencode, urljoin, urlsplit

import dns.exception
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.zone

import network as net
import runtime as rt

_metadata = rt.TTLCache()


def source_get(url, timeout=None):
    cfg = rt.config()
    for attempt in range(len(cfg.retry_backoff) + 1):
        rt.check()
        response = None
        try:
            response = net.get(url, source=True, timeout=timeout or cfg.http_timeout)
            response.raise_for_status()
            return response
        except Exception as exc:
            if isinstance(exc, (InterruptedError, PermissionError, ValueError)):
                raise
            status = response.status_code if response else None
            if status and status not in (408, 429, 500, 502, 503, 504):
                raise
            if attempt == len(cfg.retry_backoff):
                raise
            delay = cfg.retry_backoff[attempt]
            if response:
                retry_after = response.headers.get("Retry-After", "")
                try:
                    delay = max(delay, float(retry_after))
                except ValueError:
                    from email.utils import parsedate_to_datetime
                    try:
                        delay = max(delay, (parsedate_to_datetime(retry_after) - datetime.now(timezone.utc)).total_seconds())
                    except (ValueError, TypeError):
                        pass
            import random
            rt.pause(delay + random.uniform(0, 0.1))


def get_nameservers(domain):
    try:
        return [str(r.target).rstrip(".").lower() for r in rt.resolver().resolve(domain, "NS")]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def fast_resolve(host):
    ips = rt.addresses(host)
    return ips[0] if ips else None


def resolve(host):
    ip = fast_resolve(host)
    return (host, ip) if ip else None


def fast_reverse_dns(ip):
    try:
        return str(rt.resolver().resolve(dns.reversename.from_address(ip), "PTR")[0]).rstrip(".")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return ""


def fetch_crtsh(domain, timeout=None):
    url = f"https://crt.sh/?q=%.{domain}&output=json&deduplicate=Y"
    response = source_get(url, timeout)
    if response.truncated:
        # Large domains overflow the byte budget; unexpired certificates keep it parseable.
        response = source_get(url + "&exclude=expired", timeout)
    data = response.json()
    names = set()
    for record in data:
        for name in (record.get("name_value", "") + "\n" + record.get("common_name", "")).splitlines():
            name = name.strip().lower().removeprefix("*.")
            if name.endswith("." + domain):
                names.add(name)
    return names


def fetch_hackertarget(domain, timeout=None):
    response = source_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout)
    if response.truncated:
        raise ValueError("HackerTarget response exceeded byte budget")
    if response.text.lower().startswith(("error", "api count exceeded")):
        raise ValueError("HackerTarget rejected the query")
    return {line.split(",")[0].strip().lower() for line in response.text.splitlines()
            if "," in line and line.split(",")[0].strip().lower().endswith("." + domain)}


def fetch_alienvault(domain, timeout=None):
    data = source_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout).json()
    return {r.get("hostname", "").strip().lower() for r in data.get("passive_dns", [])
            if r.get("hostname", "").strip().lower().endswith("." + domain)}


def fetch_wayback(domain, max_results=50000, delay=1.0, timeout=None, user_agent=None):
    rt.pause(delay)
    query = urlencode({"url": f"*.{domain}/*", "output": "text", "fl": "original", "collapse": "urlkey", "limit": max_results})
    response = source_get("https://web.archive.org/cdx/search/cdx?" + query, timeout)
    if response.truncated:
        raise ValueError("Wayback response exceeded byte budget")
    names = set()
    for line in response.text.splitlines():
        try:
            host = urlsplit(line).hostname
            if host and host.lower().endswith("." + domain):
                names.add(host.lower())
        except ValueError:
            continue
    return names


def fetch_whois(domain):
    """Bounded RDAP registration lookup, returned in the existing UI schema."""
    data = source_get(f"https://rdap.org/domain/{domain}").json()
    events = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events", [])}
    registrar = ""
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for prop in (entity.get("vcardArray") or [None, []])[1]:
                if prop[0] == "fn":
                    registrar = prop[3]
    return {"registrar": registrar, "creation_date": events.get("registration", ""),
            "expiry_date": events.get("expiration", ""), "updated_date": events.get("last changed", ""),
            "name_servers": [n.get("ldhName", "").lower() for n in data.get("nameservers", [])],
            "status": data.get("status", []), "emails": [], "source": "RDAP"}


def detect_wildcard(domain):
    import secrets
    samples = [set(rt._resolved(f"{secrets.token_hex(12)}.{domain}")) for _ in range(3)]
    return set.union(*samples) if all(samples) else set()


def attempt_zone_transfer(domain, nameservers, per_ns_timeout=5):
    found = set()
    for ns in nameservers:
        rt.check()
        ip = fast_resolve(ns)
        if not ip:
            continue
        try:
            rt.resolver().token()
            zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=rt.remaining(per_ns_timeout), lifetime=rt.remaining(per_ns_timeout)))
            for name in zone.nodes:
                if str(name) != "@":
                    found.add(f"{name}.{domain}".lower())
                if len(found) >= rt.config().max_candidates:
                    return found
        except (dns.exception.DNSException, OSError, EOFError):
            continue
    return found


def attempt_nsec_walk(domain, nameservers):
    if not nameservers:
        return set()
    ip = fast_resolve(nameservers[0])
    if not ip:
        return set()
    def query(name, kind):
        rt.check()
        rt.resolver().token()
        return dns.query.udp(dns.message.make_query(name, kind, use_edns=True, want_dnssec=True), ip, timeout=rt.remaining(rt.config().dns_timeout))
    response = query(domain, "DNSKEY")
    if not any(rr.rdtype == dns.rdatatype.DNSKEY for section in (response.answer, response.authority) for rr in section):
        return set()
    current, seen, found = domain, set(), set()
    for _ in range(rt.config().max_nsec_hops):
        if current in seen:
            break
        seen.add(current)
        response = query(current, "NSEC")
        next_name = None
        for section in (response.answer, response.authority):
            for rrset in section:
                if rrset.rdtype == dns.rdatatype.NSEC3:
                    return found
                if rrset.rdtype == dns.rdatatype.NSEC:
                    next_name = str(rrset[0].next).rstrip(".").lower()
        if not next_name or next_name == domain or not next_name.endswith("." + domain):
            break
        found.add(next_name)
        current = next_name
    return found


def get_ip_info(ip):
    rt.allowed_ip(ip)
    def fetch():
        data = source_get(f"https://ipinfo.io/{ip}/json").json()
        if not isinstance(data, dict) or data.get("error"):
            raise ValueError("Invalid IP metadata response")
        return data
    return _metadata.get(("ipinfo", ip), fetch, rt.config().metadata_ttl)


def get_shodan_internetdb(ip, timeout=3):
    rt.allowed_ip(ip)
    def fetch():
        response = net.get(f"https://internetdb.shodan.io/{ip}", source=True, timeout=timeout)
        if response.status_code == 404:
            data = {"ports": []}
        else:
            response.raise_for_status()
            data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Invalid InternetDB response")
        return {**data, "source": "internetdb", "observed_at": datetime.now(timezone.utc).isoformat()}
    return _metadata.get(("internetdb", ip), fetch, rt.config().metadata_ttl)


def get_paid_shodan(ip):
    rt.allowed_ip(ip)
    # Cache identity is key-specific without retaining the secret in diagnostic keys.
    import hashlib
    key = rt.config().shodan_key
    def fetch():
        data = source_get(f"https://api.shodan.io/shodan/host/{ip}?" + urlencode({"key": key})).json()
        return {k: data[k] for k in ("org", "os", "ports", "hostnames", "tags", "vulns") if k in data}
    return _metadata.get(("shodan", ip, hashlib.sha256(key.encode()).hexdigest()), fetch, rt.config().metadata_ttl)


def tcp_check(ip, port, timeout=3):
    try:
        with rt.slot(rt.runtime().http_slots), net.connect(ip, port, timeout):
            return port
    except OSError:
        return None


def check_ssh(ip, timeout=1.5):
    try:
        with rt.slot(rt.runtime().http_slots), net.connect(ip, 22, timeout) as sock:
            with net.watch_socket(sock):
                return sock.recv(128).decode(errors="replace").strip().split("\n")[0]
    except OSError:
        return ""


def probe(host, scheme, port, timeout=None):
    from subdomain_enum import _detect_tech, _get_title
    label = scheme if port in (80, 443) else f"{scheme}{port}"
    url = f"{scheme}://{host}" + (f":{port}" if port not in (80, 443) else "")
    response = net.get(url, timeout=timeout, verify=False)
    body = response.text
    entry = {"server": response.headers.get("server", "unknown server"), "status": response.status_code,
             "title": _get_title(body)[:80], "truncated": response.truncated, "_body": body,
             "observed_at": datetime.now(timezone.utc).isoformat()}
    if rt.config().enable_tech_fingerprint:
        entry["tech"] = _detect_tech(response.headers, body)
    if response.history:
        entry.update(redirects=[{"status": r.status_code, "url": urljoin(r.url, r.headers.get("Location", ""))} for r in response.history],
                     final_status=response.status_code, final_url=response.url)
    return label, entry


def get_ssl_cert_info(host, timeout=3):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    ips = rt.addresses(host)
    if not ips:
        return {}
    with rt.slot(rt.runtime().http_slots), net.connect(ips[0], 443, timeout) as raw:
        with net.tls_context(False).wrap_socket(raw, server_hostname=host) as sock:
            with net.watch_socket(sock):
                cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
    def attribute(oid):
        values = cert.subject.get_attributes_for_oid(oid)
        return values[0].value if values else ""
    expiry = cert.not_valid_after_utc
    days = (expiry - datetime.now(timezone.utc)).days
    result = {"cn": attribute(NameOID.COMMON_NAME), "o": attribute(NameOID.ORGANIZATION_NAME),
              "expires": expiry.date().isoformat(), "days_remaining": days, "trust": "not_validated"}
    try:
        result["sans"] = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        result["sans"] = []
    for limit, severity in ((7, "CRITICAL"), (30, "HIGH"), (90, "MEDIUM"), (180, "LOW")):
        if days <= limit:
            result.update(expiry_alert=severity, alert_label="EXPIRED" if days < 0 else f"EXPIRES WITHIN {limit} DAYS")
            break
    return result


def check_takeover(host, timeout=5, evidence=None, body=None):
    from subdomain_enum import _TAKEOVER_FINGERPRINTS
    evidence = evidence if evidence is not None else rt.dns_evidence(host)
    for cname in evidence.get("cname_chain", []):
        cname = cname.lower().rstrip(".")
        for pattern, (service, fingerprint) in _TAKEOVER_FINGERPRINTS.items():
            if cname == pattern or cname.endswith("." + pattern):
                if body is not None and fingerprint.lower() in body.lower():
                    return {"cname": cname, "service": service, "status": "suspected",
                            "fingerprint": fingerprint, "confidence": "provider_error_page"}
                if not evidence.get("addresses") and not evidence.get("non_public"):
                    return {"cname": cname, "service": service, "status": "suspected",
                            "fingerprint": "No terminal A/AAAA record", "confidence": "dangling_cname"}
    return None


FALLBACK_PORTS = (80, 443, 22, 8080, 8443, 21, 23, 25, 53, 110, 143, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017)


def socket_scan(ip, top_ports=20):
    ports = FALLBACK_PORTS[:top_ports]
    with rt.ContextExecutor(max_workers=min(8, len(ports))) as ex:
        results = ex.map(lambda p: tcp_check(ip, p, 0.5), ports)
    return sorted(p for p in results if p is not None)


def nmap_scan_ips(ips, top_ports=20, timeout=30):
    from subdomain_enum import _parse_nmap_xml
    for ip in ips:
        rt.allowed_ip(ip)
    path = shutil.which("nmap")
    if not path:
        return {ip: socket_scan(ip, top_ports) for ip in ips}
    results = {}
    for version in (4, 6):
        group = [ip for ip in ips if ipaddress.ip_address(ip).version == version]
        if not group:
            continue
        cmd = [path, "-sT", "-Pn", "-n", "--top-ports", str(top_ports), "-T4", "--max-retries", "2",
               "--host-timeout", f"{max(1, int(timeout))}s", "-oX", "-", "--noninteractive"]
        if version == 6:
            cmd.append("-6")
        proc = subprocess.Popen(cmd + group, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            while True:
                rt.check()
                try:
                    stdout, _ = proc.communicate(timeout=min(0.1, rt.remaining(timeout)))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if proc.returncode:
                raise RuntimeError("nmap failed")
            parsed = _parse_nmap_xml(stdout)
            results.update({ip: parsed.get(ip) for ip in group})
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    return results


def ping_host(host, timeout=1):
    path = shutil.which("ping")
    ips = rt.addresses(host) if path else []
    if not ips:
        return False
    cmd = [path, "-n", "1", "-w", str(timeout * 1000), ips[0]] if sys.platform == "win32" else [path, "-c", "1", "-W", str(timeout), ips[0]]
    with rt.slot(rt.runtime().http_slots):
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while proc.poll() is None:
                rt.pause(0.05)
            return proc.returncode == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
