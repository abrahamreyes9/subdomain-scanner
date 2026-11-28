#!/usr/bin/env python3
"""Discovery heuristics and DNS record reporting shared by the scheduler.

Network calls live in recon.py/network.py; scheduling lives in scanner.py.
This module keeps the pure helpers (candidate generation, fingerprints,
nmap XML parsing) and the zone-record report used by the UI.
"""

import itertools
import logging
import re
import xml.etree.ElementTree as ET

import dns.resolver

import runtime as rt
from recon import check_ssh, fast_resolve, fast_reverse_dns, get_ip_info
from runtime import ContextExecutor as ThreadPoolExecutor

log = logging.getLogger(__name__)

_TAKEOVER_FINGERPRINTS: dict[str, tuple[str, str]] = {
    "github.io":            ("GitHub Pages",    "There isn't a GitHub Pages site here"),
    "githubusercontent.com": ("GitHub Pages",   "There isn't a GitHub Pages site here"),
    "herokuapp.com":        ("Heroku",          "No such app"),
    "herokussl.com":        ("Heroku",          "No such app"),
    "s3.amazonaws.com":     ("AWS S3",          "NoSuchBucket"),
    "amazonaws.com":        ("AWS S3",          "NoSuchBucket"),
    "azurewebsites.net":    ("Azure",           "404 Web Site not found"),
    "cloudapp.net":         ("Azure",           "404 Web Site not found"),
    "trafficmanager.net":   ("Azure Traffic",   "404 Web Site not found"),
    "fastly.net":           ("Fastly",          "Fastly error: unknown domain"),
    "zendesk.com":          ("Zendesk",         "Help Center Closed"),
    "netlify.com":          ("Netlify",         "Not Found - Request ID"),
    "netlify.app":          ("Netlify",         "Not Found - Request ID"),
    "vercel.app":           ("Vercel",          "The deployment could not be found"),
    "readthedocs.io":       ("ReadTheDocs",     "unknown to Read the Docs"),
    "surge.sh":             ("Surge",           "project not found"),
    "bitbucket.io":         ("Bitbucket",       "Repository not found"),
    "ghost.io":             ("Ghost",           "The thing you were looking for is no longer here"),
    "tumblr.com":           ("Tumblr",          "There's nothing here"),
    "wordpress.com":        ("WordPress",       "Do you want to register"),
    "uservoice.com":        ("UserVoice",       "This UserVoice subdomain is currently available"),
    "freshdesk.com":        ("Freshdesk",       "Page not found"),
    "unbounce.com":         ("Unbounce",        "The requested URL was not found"),
    "statuspage.io":        ("Statuspage",      "page not found"),
    "feedpress.me":         ("FeedPress",       "The feed has not been found"),
    "readme.io":            ("ReadMe",          "Project doesnt exist"),
    "helpscoutdocs.com":    ("HelpScout",       "No settings were found for this company"),
    "campaignmonitor.com":  ("CampaignMonitor", "Trying to access your account?"),
    "pingdom.com":          ("Pingdom",         "Sorry, couldn't find the status page"),
    "cargo.site":           ("Cargo",           "If you're moving your Cargo site"),
    "launchrock.com":       ("Launchrock",      "It looks like you may have taken a wrong turn"),
    "strikingly.com":       ("Strikingly",      "page not found"),
}


_get_resolver = rt.resolver


def _quiet(fn, *args):
    """Run one report lookup; degrade that field instead of losing the whole row."""
    try:
        return fn(*args)
    except (InterruptedError, TimeoutError):
        raise
    except Exception as exc:
        log.debug("%s%r unavailable: %s", fn.__name__, args, type(exc).__name__)
        return None


# ── DNS enumeration ───────────────────────────────────────────────────────────


SRV_PREFIXES = (
    "_http._tcp", "_https._tcp", "_ftp._tcp", "_smtp._tcp",
    "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp",
    "_submission._tcp", "_caldav._tcp", "_carddav._tcp",
    "_xmpp-client._tcp", "_xmpp-server._tcp", "_sip._tcp", "_sip._udp",
    "_sipfederationtls._tcp", "_autodiscover._tcp", "_ldap._tcp",
    "_kerberos._tcp", "_vpn._tcp",
)


def dns_records(domain: str) -> set[str]:
    """Names taken from the zone's own records: NS, MX, SPF targets and SRV.

    Answers come from the shared cached resolver, so the report collector's
    NS/MX/TXT queries are not repeated on the wire.
    """
    resolver = _get_resolver()
    suffix = f".{domain}"
    found = set()

    def keep(host):
        host = str(host).rstrip(".").lower()
        if host.endswith(suffix):
            found.add(host)

    for record in _quiet(resolver.resolve, domain, "NS") or []:
        keep(record.target)
    for record in _quiet(resolver.resolve, domain, "MX") or []:
        keep(record.exchange)
    for record in _quiet(resolver.resolve, domain, "TXT") or []:
        # SPF targets frequently name infrastructure that no passive source lists.
        for part in b"".join(record.strings).decode(errors="ignore").split():
            for prefix in ("include:", "a:", "mx:", "ptr:"):
                if part.startswith(prefix):
                    keep(part[len(prefix):].strip())

    def srv(prefix):
        return [r.target for r in (_quiet(resolver.resolve, f"{prefix}.{domain}", "SRV") or [])]

    with ThreadPoolExecutor(max_workers=len(SRV_PREFIXES)) as ex:
        for targets in ex.map(srv, SRV_PREFIXES):
            for target in targets:
                keep(target)
    return found


# ── Candidate generation ──────────────────────────────────────────────────────


def _is_valid_dns_label(label: str) -> bool:
    """RFC 1035 label validation: alphanumeric + hyphens, 1-63 chars, no leading/trailing hyphen."""
    return (
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and re.fullmatch(r"[A-Za-z0-9-]+", label) is not None
    )


def _build_markov(labels: list[str], order: int = 2) -> dict[str, dict[str, int]]:
    """Build character n-gram frequency table from label strings."""
    model: dict[str, dict[str, int]] = {}
    for label in labels:
        s = "\x00" * order + label + "\x01"
        for i in range(len(s) - order):
            ctx = s[i:i + order]
            nxt = s[i + order]
            model.setdefault(ctx, {}).setdefault(nxt, 0)
            model[ctx][nxt] += 1
    return model


def _markov_sample(model: dict, order: int, rng, max_len: int = 24) -> str | None:
    """Sample one label from the Markov model."""
    ctx = "\x00" * order
    out: list[str] = []
    for _ in range(max_len):
        nexts = model.get(ctx)
        if not nexts:
            break
        chars = list(nexts.keys())
        weights = [nexts[c] for c in chars]
        char = rng.choices(chars, weights=weights)[0]
        if char == "\x01":
            break
        out.append(char)
        ctx = (ctx + char)[1:]
    return "".join(out) if len(out) >= 3 else None


def generate_permutations(found: set[str], domain: str,
                          max_perms: int = 10_000,
                          high_suffixes: list[str] | None = None,
                          low_suffixes: list[str] | None = None,
                          separators: list[str] | None = None,
                          enable_markov: bool = True, max_markov_candidates: int = 500) -> list[str]:
    """Generate smart subdomain permutations from discovered prefixes.

    Combines known prefixes with high/low-value suffixes (dev, prod, test, etc.)
    to find related subdomains. Deduplicates against `found` set and caps output.

    Returns a list of candidate FQDNs (not yet in `found`).
    """
    if high_suffixes is None:
        high_suffixes = ["dev", "prod", "test", "staging", "internal", "api", "admin"]
    if low_suffixes is None:
        low_suffixes = ["1", "2", "3", "old", "new"]
    if separators is None:
        separators = ["-", ""]

    # Extract single-label prefixes from already-found subdomains
    prefixes: set[str] = set()
    for fqdn in found:
        if not fqdn.endswith(f".{domain}"):
            continue
        prefix = fqdn[: -(len(domain) + 1)]
        if "." in prefix or not prefix:
            continue
        prefixes.add(prefix)

    candidates: list[str] = []
    seen: set[str] = set(found)
    count = 0

    for suffix_set in (high_suffixes, low_suffixes):
        for prefix, sep, suffix in itertools.product(sorted(prefixes), separators, suffix_set):
            if count >= max_perms:
                return candidates
            label = f"{prefix}{sep}{suffix}"
            fqdn = f"{label}.{domain}"
            if fqdn not in seen and _is_valid_dns_label(label):
                candidates.append(fqdn)
                seen.add(fqdn)
                count += 1

    # Also generate suffix-prefix combinations (e.g. "dev-mail" from prefix "mail")
    for suffix_set in (high_suffixes,):
        for suffix, sep, prefix in itertools.product(suffix_set, separators, sorted(prefixes)):
            if count >= max_perms:
                return candidates
            label = f"{suffix}{sep}{prefix}"
            fqdn = f"{label}.{domain}"
            if fqdn not in seen and _is_valid_dns_label(label):
                candidates.append(fqdn)
                seen.add(fqdn)
                count += 1

    # Markov-chain candidates (requires enough training data)
    if enable_markov and len(prefixes) >= 5 and count < max_perms:
        import random
        rng = random.Random(42)
        markov_model = _build_markov(sorted(prefixes), order=2)
        budget = min(max_perms - count, max_markov_candidates)
        target_count = count + budget
        attempts = 0
        while count < target_count and attempts < budget * 4:
            label = _markov_sample(markov_model, order=2, rng=rng)
            attempts += 1
            if label and _is_valid_dns_label(label):
                fqdn = f"{label}.{domain}"
                if fqdn not in seen:
                    candidates.append(fqdn)
                    seen.add(fqdn)
                    count += 1

    return candidates


# ── active DNS brute-force ─────────────────────────────────────────────────────

COMMON_SUBDOMAINS = [
    # ── Core web ──────────────────────────────────────────────────────────────
    "www", "www2", "www3", "web", "website", "site",
    "m", "mobile", "wap", "touch",

    # ── API & services ────────────────────────────────────────────────────────
    "api", "api2", "api-v1", "api-v2", "api-v3", "apiv1", "apiv2",
    "apis", "api-gateway", "gateway", "gw",
    "graphql", "grpc", "rest", "soap", "rpc",
    "services", "service", "svc", "microservice",
    "backend", "server", "edge",
    "webhook", "webhooks", "callbacks",
    "partner-api", "partners", "partner",
    "broker", "queue", "events", "stream",

    # ── Environments ──────────────────────────────────────────────────────────
    "dev", "develop", "development",
    "staging", "stage", "stg",
    "test", "testing", "tst",
    "uat", "sit", "integration",
    "qa", "qat",
    "prod", "production",
    "beta", "alpha", "preview", "sandbox", "demo",
    "canary", "release",

    # ── Applications & portals ────────────────────────────────────────────────
    "app", "apps", "application",
    "portal", "my", "account", "accounts", "dashboard",
    "admin", "administrator", "management", "manage", "console",
    "panel", "control", "controlpanel", "cp",
    "backoffice", "back-office", "bo",
    "crm", "erp", "cms", "lms",
    "extranet", "intranet", "internal", "corp", "corporate",
    "hub", "platform",
    "customer", "client", "clients", "members", "member",
    "selfservice", "self-service",
    "agent", "agents", "broker-portal",

    # ── Authentication & identity ─────────────────────────────────────────────
    "auth", "authentication", "authorize",
    "login", "signin", "signup", "register",
    "sso", "saml", "oauth", "oidc",
    "id", "identity", "idp", "adfs", "ldap",
    "mfa", "2fa", "otp",
    "password", "reset",

    # ── CDN, static & media ───────────────────────────────────────────────────
    "cdn", "cdn1", "cdn2",
    "static", "assets", "asset",
    "media", "img", "images", "image",
    "video", "videos", "streaming", "live",
    "download", "downloads", "files", "docs-cdn",
    "fonts", "js", "css",
    "upload", "uploads",

    # ── Email & messaging ─────────────────────────────────────────────────────
    "mail", "mail2", "webmail", "email",
    "smtp", "smtps", "pop", "pop3", "imap", "imaps",
    "mx", "mx1", "mx2",
    "outlook", "exchange", "owa",
    "newsletter", "mailer", "notify", "notifications",
    "chat", "messaging", "teams",

    # ── Developer & DevOps ────────────────────────────────────────────────────
    "git", "gitlab", "github", "bitbucket", "svn",
    "ci", "cd", "cicd", "jenkins", "bamboo", "circleci",
    "build", "builds", "deploy", "deployment",
    "registry", "docker", "containers", "k8s", "kubernetes",
    "helm", "terraform", "ansible",
    "nexus", "artifactory", "packages",
    "sonar", "sonarqube",

    # ── Monitoring & observability ────────────────────────────────────────────
    "monitor", "monitoring",
    "grafana", "kibana", "elastic", "elasticsearch",
    "splunk", "datadog", "newrelic",
    "logs", "logging", "log",
    "metrics", "tracing", "trace",
    "status", "statuspage", "uptime", "health",
    "alerting", "alerts", "pagerduty",
    "apm",

    # ── Databases & storage ───────────────────────────────────────────────────
    "db", "db1", "db2", "database",
    "mysql", "postgres", "postgresql", "mssql",
    "redis", "memcache", "mongo", "mongodb", "cassandra",
    "s3", "storage", "blob",
    "backup", "backups", "archive",
    "datalake", "warehouse", "bigquery",

    # ── Security ──────────────────────────────────────────────────────────────
    "vpn", "vpn1", "vpn2", "remote", "remotework",
    "secure", "ssl", "tls",
    "waf", "firewall", "proxy",
    "bastion", "jump",
    "vault", "secrets",
    "siem", "sentinel",

    # ── DNS & network infra ───────────────────────────────────────────────────
    "ns", "ns1", "ns2", "ns3", "ns4",
    "dns", "dns1", "dns2",
    "ftp", "sftp", "ssh",
    "ntp", "sip", "voip",

    # ── E-commerce & payments ─────────────────────────────────────────────────
    "shop", "store", "ecommerce", "cart",
    "pay", "payment", "payments", "checkout",
    "billing", "invoice", "invoices", "finance",
    "claims", "quotes", "quote",
    "insurance", "policy", "policies",

    # ── Support & communication ───────────────────────────────────────────────
    "support", "helpdesk", "help",
    "servicedesk", "service-desk", "itsm",
    "jira", "confluence", "wiki", "kb", "knowledgebase",
    "zendesk", "freshdesk", "intercom",
    "live-chat", "livechat",
    "community", "forum",

    # ── Marketing & content ───────────────────────────────────────────────────
    "blog", "news", "press", "media-room",
    "marketing", "promo", "promotions",
    "landing", "campaigns", "campaign",
    "links", "go", "click", "track", "tracking",
    "analytics", "insights",

    # ── Hosting & control panels ──────────────────────────────────────────────
    "cpanel", "whm", "plesk", "directadmin", "direct",
    "hosting", "host",
]


def _parse_nmap_xml(xml_str: str) -> dict[str, list[int]]:
    """Parse nmap -oX output into {ip: [open_port_numbers]}."""
    result: dict[str, list[int]] = {}
    try:
        root = ET.fromstring(xml_str)
        for host_el in root.findall("host"):
            addr_el = host_el.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address[@addrtype='ipv6']")
            if addr_el is None:
                continue
            ip = addr_el.get("addr", "")
            ports = []
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    state_el = port_el.find("state")
                    if state_el is not None and state_el.get("state") == "open":
                        try:
                            ports.append(int(port_el.get("portid", 0)))
                        except ValueError:
                            continue
            if host_el.find("status") is not None and host_el.find("status").get("state") == "up":
                result[ip] = sorted(ports)
    except ET.ParseError:
        pass
    return result


def resolve_ip(hostname: str) -> str:
    return fast_resolve(hostname) or ""


def reverse_dns(ip: str) -> str:
    return fast_reverse_dns(ip)


# ── HTTP probing & tech detection ─────────────────────────────────────────────

TECH_PATTERNS = [
    # (header_or_body, pattern, label)
    ("server",          r"cloudfront",          "Amazon CloudFront"),
    ("server",          r"cloudflare",          "Cloudflare"),
    ("server",          r"apache",              "Apache HTTP Server"),
    ("server",          r"nginx",               "nginx"),
    ("server",          r"microsoft-iis",       "Microsoft IIS"),
    ("server",          r"litespeed",           "LiteSpeed"),
    ("server",          r"openresty",           "OpenResty"),
    ("server",          r"csw",                 "Campaign Monitor (csw)"),
    ("server",          r"snow_adc",            "ServiceNow ADC"),
    ("x-powered-by",    r"php",                 "PHP"),
    ("x-powered-by",    r"asp\.net",            "ASP.NET"),
    ("x-powered-by",    r"express",             "Express.js"),
    ("via",             r"cloudfront",          "Amazon CloudFront"),
    ("cf-ray",          r".",                   "Cloudflare"),
    ("x-amz-cf-id",     r".",                   "Amazon CloudFront"),
    ("x-azure-ref",     r".",                   "Microsoft Azure"),
    ("body",            r"jquery",              "jQuery"),
    ("body",            r"react",               "React"),
    ("body",            r"angular",             "Angular"),
    ("body",            r"vue\.js",             "Vue.js"),
    ("body",            r"wp-content",          "WordPress"),
    ("body",            r"shopify",             "Shopify"),
    ("body",            r"drupal",              "Drupal"),
    ("body",            r"joomla",              "Joomla"),
    ("body",            r"bootstrap",           "Bootstrap"),
    ("body",            r"amazon web services", "Amazon Web Services"),
    ("body",            r"azurewebsites",       "Microsoft Azure"),
    ("body",            r"amazonaws\.com",      "Amazon Web Services"),
]

# Pre-compiled patterns + a per-label deduped iteration order
_TECH_COMPILED = [(source, re.compile(pattern, re.I), label)
                  for source, pattern, label in TECH_PATTERNS]
_TITLE_RE = re.compile(r"<title[^>]*>([^<]{1,120})", re.I)


def _get_title(html: str) -> str:
    m = _TITLE_RE.search(html)
    return m.group(1).strip() if m else ""


def _detect_tech(headers: dict, body: str) -> list[str]:
    found = []
    headers = {k.lower(): v for k, v in headers.items()}
    body_slice = body[:50000]
    seen = set()
    for source, pattern, label in _TECH_COMPILED:
        if label in seen:
            continue
        if source == "body":
            target = body_slice
        else:
            target = headers.get(source, "")
            if not target:
                continue
        if pattern.search(target):
            found.append(label)
            seen.add(label)
    return found


def _parse_org(info: dict) -> tuple[str, str]:
    org = info.get("org", "")
    if org.startswith("AS"):
        parts = org.split(" ", 1)
        return parts[0], parts[1] if len(parts) > 1 else ""
    return "", org


# ── DNS record collection ──────────────────────────────────────────────────────

def _zone_rows(hosts: list[str], want_ssh: bool = False) -> dict[str, dict]:
    """Resolve and enrich NS/MX hosts in parallel. One failure never empties the table."""
    if not hosts:
        return {}
    cfg = rt.config()
    # NS rows keep the ssh column even when banner grabbing is switched off.
    probe_ssh = want_ssh and cfg.enable_tcp
    with ThreadPoolExecutor(max_workers=min(16, len(hosts) * 3)) as ex:
        resolutions = {host: ex.submit(_quiet, resolve_ip, host) for host in hosts}
        ips = {host: resolutions[host].result() or "" for host in hosts}
        # The same feature switches that gate host enrichment gate the zone report.
        lookups = {host: (ex.submit(_quiet, get_ip_info, ip) if cfg.enable_ip_info else None,
                          ex.submit(_quiet, reverse_dns, ip) if cfg.enable_rdns else None,
                          ex.submit(_quiet, check_ssh, ip) if probe_ssh else None)
                   for host, ip in ips.items() if ip}
    rows = {}
    for host in hosts:
        info_job, rdns_job, ssh_job = lookups.get(host, (None, None, None))
        info = (info_job.result() if info_job else None) or {}
        asn, asn_name = _parse_org(info)
        rows[host] = {"host": host, "ip": ips[host], "rdns": (rdns_job.result() if rdns_job else "") or "",
                      "asn": asn, "asn_name": asn_name, "cidr": info.get("network", ""),
                      "country": info.get("country", "")}
        if want_ssh:
            rows[host]["ssh"] = (ssh_job.result() if ssh_job else "") or ""
    return rows


def _collect_mx_records(domain: str, resolver: dns.resolver.Resolver) -> list[dict]:
    answer = _quiet(resolver.resolve, domain, "MX")
    if answer is None:
        return []
    ordered = sorted(((r.preference, str(r.exchange).rstrip(".")) for r in answer), key=lambda item: item[0])
    rows = _zone_rows([host for _, host in ordered])
    return [{"pref": pref, **rows[host]} for pref, host in ordered]


def _collect_ns_records(domain: str, resolver: dns.resolver.Resolver) -> list[dict]:
    answer = _quiet(resolver.resolve, domain, "NS")
    if answer is None:
        return []
    hosts = [str(r.target).rstrip(".") for r in answer]
    rows = _zone_rows(hosts, want_ssh=True)
    return [rows[host] for host in hosts]


def _collect_txt_soa_records(domain: str, resolver: dns.resolver.Resolver) -> tuple[list[str], dict | None]:
    txt_data: list[str] = []
    answer = _quiet(resolver.resolve, domain, "TXT")
    for record in answer or []:
        txt_data.append(b"".join(record.strings).decode(errors="ignore"))
    soa_answer = _quiet(resolver.resolve, domain, "SOA")
    soa_data = None
    if soa_answer:
        soa = soa_answer[0]
        soa_data = {"mname": str(soa.mname).rstrip("."), "rname": str(soa.rname).rstrip("."),
                    "serial": soa.serial, "refresh": soa.refresh, "retry": soa.retry, "expire": soa.expire}
    return txt_data, soa_data


def fetch_dmarc(domain: str) -> dict:
    """Query _dmarc.{domain} TXT and parse the DMARC policy. Zero scan-time cost
    when called in parallel with other DNS queries."""
    resolver = _get_resolver()
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        record = b"".join(answers[0].strings).decode(errors="ignore")
        if not record.startswith("v=DMARC1"):
            return {"missing": True, "risk": "CRITICAL"}
        tags: dict[str, str] = {}
        for part in record.split(";"):
            part = part.strip()
            if "=" in part:
                k, _, v = part.partition("=")
                tags[k.strip()] = v.strip()
        policy = tags.get("p", "none").lower()
        risk = {"none": "HIGH", "quarantine": "MEDIUM", "reject": "SECURE"}.get(policy, "HIGH")
        return {
            "record": record,
            "policy": policy,
            "rua": tags.get("rua", ""),
            "pct": int(tags.get("pct", 100)),
            "risk": risk,
        }
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"missing": True, "risk": "CRITICAL"}
    except Exception:
        return {}


def analyze_spf(txt_records: list[str]) -> dict:
    """Parse the SPF record from already-fetched TXT records. No network calls."""
    spf = next((r for r in txt_records if r.startswith("v=spf1")), None)
    if not spf:
        return {"missing": True, "risk": "HIGH"}
    parts = spf.split()
    all_mechanism = next((p for p in parts if p.endswith("all")), None)
    risk_map = {
        "+all": "CRITICAL", "all": "CRITICAL", "?all": "HIGH",
        "~all": "MEDIUM",   "-all": "SECURE",
    }
    risk = risk_map.get(all_mechanism, "HIGH") if all_mechanism else "HIGH"
    return {
        "record":   spf,
        "policy":   all_mechanism or "missing",
        "risk":     risk,
        "includes": [p[len("include:"):] for p in parts if p.startswith("include:")],
        "ip4":      [p[len("ip4:"):] for p in parts if p.startswith("ip4:")],
        "ip6":      [p[len("ip6:"):] for p in parts if p.startswith("ip6:")],
    }


def collect_dns_records(domain: str) -> dict:
    """Collect MX, NS, TXT, SOA, DMARC, and SPF records.

    MX, NS, TXT/SOA, and DMARC queries run in parallel so DMARC adds
    zero wall-clock time to the scan.
    """
    resolver = _get_resolver()
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_txt_soa = ex.submit(_collect_txt_soa_records, domain, resolver)
        f_mx      = ex.submit(_collect_mx_records,      domain, resolver)
        f_ns      = ex.submit(_collect_ns_records,      domain, resolver)
        f_dmarc   = ex.submit(fetch_dmarc,              domain)

    txt_data, soa_data = f_txt_soa.result()
    return {
        "mx":    f_mx.result(),
        "ns":    f_ns.result(),
        "txt":   txt_data,
        "soa":   soa_data,
        "dmarc": f_dmarc.result(),
        "spf":   analyze_spf(txt_data),
    }


def main():
    """Legacy entry point: `python subdomain_enum.py` runs the shared CLI."""
    from cli import main as run_cli
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
