import contextlib
import gzip
import io
import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from config import Config
from context import ScanContext
import network
import recon
import runtime
import scanner
import subdomain_enum
from output import OutputFormatter
from subdomain_enum import _detect_tech, generate_permutations, _parse_nmap_xml


def light_config(**kwargs):
    values = dict(enable_brute=False, enable_permutations=False, enable_whois=False,
                  enable_wayback=False, enable_nsec_walk=False, enable_axfr=False,
                  enable_http=False, enable_ssl=False, enable_rdns=False,
                  enable_ip_info=False, enable_shodan=False, enable_nmap=False,
                  enable_tcp=False, enable_ping=False)
    values.update(kwargs)
    return Config(**values)


class ConfigTests(unittest.TestCase):
    def test_typed_environment_and_validation(self):
        with patch.dict(os.environ, {"MAX_WORKERS": "7", "ENRICH_THREADS": "9", "RETRY_BACKOFF": "0.1,0.2"}, clear=True):
            cfg = Config.load()
        self.assertEqual((cfg.max_workers, cfg.max_dns_workers, cfg.enrich_threads), (7, 7, 9))
        self.assertEqual(cfg.retry_backoff, [0.1, 0.2])
        for name, value in (("MAX_WORKERS", "0"), ("DNS_BURST", "0"), ("HTTP_TIMEOUT", "nan"), ("ENABLE_HTTP", "typo")):
            with patch.dict(os.environ, {name: value}, clear=True), self.assertRaises(ValueError):
                Config.load()

    def test_profile_replaces_instead_of_stacking(self):
        with patch.dict(os.environ, {"PROFILE": "fast"}, clear=True):
            cfg = Config.load()
        self.assertTrue(cfg.enable_nmap)
        deep = cfg.with_profile("deep")
        self.assertTrue(deep.enable_nmap and deep.enable_wayback)
        self.assertFalse(cfg.with_profile("fast").enable_nmap)

    def test_fast_profile(self):
        cfg = Config().with_profile("fast")
        self.assertFalse(cfg.enable_nmap or cfg.enable_nsec_walk or cfg.enable_wayback)
        self.assertEqual(cfg.max_permutations, 1000)
        self.assertNotIn("api_key", cfg.public_dict())


class StateTests(unittest.TestCase):
    def test_full_queue_cannot_block_finish(self):
        q = queue.Queue(maxsize=1)
        q.put("occupied")
        ctx = ScanContext(q)
        ctx.emit({"type": "status"})
        ctx.finish("cancelled")
        self.assertTrue(ctx.cancelled)
        self.assertEqual(ctx.status, "cancelled")

    def test_cancel_after_finish_keeps_the_outcome(self):
        ctx = ScanContext()
        ctx.finish("complete", "all done")
        ctx.cancel("late")
        self.assertEqual((ctx.status, ctx.reason, ctx.cancelled), ("complete", "all done", False))

    def test_replay_snapshot_and_independent_readers(self):
        ctx = ScanContext(history=2)
        for version in range(1, 5):
            ctx.emit({"type": "enriched", "host": "x.example.org", "version": version})
        first = ctx.since(0)
        self.assertEqual(first[0][1]["type"], "snapshot")
        self.assertEqual(first[0][1]["results"]["x.example.org"]["version"], 4)
        self.assertEqual(ctx.since(3), ctx.since(3))
        ctx.finish()
        sequence = ctx.sequence
        ctx.finish()
        self.assertEqual(sequence, ctx.sequence)


class CacheTests(unittest.TestCase):
    def test_single_flight_expiration_and_error_recovery(self):
        cache = runtime.TTLCache()
        count = []
        entered, release = threading.Event(), threading.Event()
        def fetch():
            count.append(1)
            entered.set()
            release.wait(2)
            return 42
        with ThreadPoolExecutor(max_workers=8) as ex:
            futures = [ex.submit(cache.get, "ip", fetch, 0.05) for _ in range(8)]
            self.assertTrue(entered.wait(1))
            time.sleep(0.05)
            release.set()
            self.assertEqual([f.result() for f in futures], [42] * 8)
        self.assertEqual(len(count), 1)
        time.sleep(0.06)
        self.assertEqual(cache.get("ip", lambda: 43), 43)
        with self.assertRaises(OSError):
            cache.get("failure", lambda: (_ for _ in ()).throw(OSError()))
        self.assertEqual(cache.get("failure", lambda: "recovered"), "recovered")


class SchedulerTests(unittest.TestCase):
    def source_mocks(self, extra=None):
        patches = {"get_nameservers": lambda d: [], "detect_wildcard": lambda d: set(),
                   "fetch_crtsh": lambda d: {"www.audit.test"},
                   "fetch_hackertarget": lambda d: set(), "fetch_alienvault": lambda d: set()}
        patches.update(extra or {})
        stack = ExitStack()
        for name, fn in patches.items():
            stack.enter_context(patch.object(recon, name, fn))
        stack.enter_context(patch.object(scanner, "dns_records", lambda d: set()))
        stack.enter_context(patch.object(scanner, "collect_dns_records", lambda d: {}))
        stack.enter_context(patch.object(runtime, "dns_evidence", lambda h: {"addresses": ["8.8.8.8"], "cname_chain": []}))
        return stack

    def test_no_nameservers_and_effective_config(self):
        cfg = light_config(max_workers=7, max_dns_workers=7, enrich_threads=9, http_timeout=0.75)
        with self.source_mocks():
            ctx = scanner.run_scan("audit.test", cfg=cfg)
        self.assertEqual(ctx.status, "complete")
        self.assertIn("www.audit.test", ctx.results)
        event = next(e for _, e in ctx.events if e["type"] == "config")
        self.assertEqual(event["data"]["enrich_threads"], 9)
        self.assertEqual(event["data"]["http_timeout"], 0.75)

    def test_apex_is_scanned_even_though_no_source_lists_it(self):
        with self.source_mocks():
            ctx = scanner.run_scan("audit.test", cfg=light_config())
        self.assertIn("audit.test", ctx.results)
        self.assertEqual(ctx.discoveries["audit.test"]["source"], "apex")

    def test_discovery_does_not_wait_for_slow_source(self):
        entered, release = threading.Event(), threading.Event()
        ctx = ScanContext()
        def slow(domain):
            entered.set()
            release.wait(2)
            return set()
        with self.source_mocks({"fetch_alienvault": slow}):
            thread = threading.Thread(target=scanner.run_scan, args=("audit.test",), kwargs={"cfg": light_config(), "ctx": ctx})
            thread.start()
            try:
                self.assertTrue(entered.wait(1))
                end = time.monotonic() + 1
                while "www.audit.test" not in ctx.results and time.monotonic() < end:
                    time.sleep(0.01)
                self.assertIn("www.audit.test", ctx.results)
                self.assertEqual(ctx.status, "running")
            finally:
                release.set()
                thread.join(3)

    def test_nmap_does_not_block_and_ip_work_is_shared(self):
        entered, release = threading.Event(), threading.Event()
        info_calls = []
        ctx = ScanContext()
        def nmap(ips, *args):
            entered.set()
            release.wait(2)
            return {ip: [5432] for ip in ips}
        def info(ip):
            info_calls.append(ip)
            return {"org": "AS123 Test"}
        cfg = light_config(enable_nmap=True, enable_ip_info=True)
        initial = {"a.audit.test": "8.8.8.8", "b.audit.test": "8.8.8.8"}
        with patch.object(recon, "nmap_scan_ips", nmap), patch.object(recon, "get_ip_info", info):
            thread = threading.Thread(target=scanner.run_scan, args=("audit.test",), kwargs={"cfg": cfg, "ctx": ctx, "initial": initial})
            thread.start()
            try:
                self.assertTrue(entered.wait(1))
                self.assertEqual(len(ctx.results), 2)
                self.assertEqual(ctx.status, "running")
            finally:
                release.set()
                thread.join(3)
        self.assertEqual(info_calls, ["8.8.8.8"])
        self.assertEqual(ctx.results["a.audit.test"]["ports"], [5432])
        self.assertEqual(ctx.results["a.audit.test"]["accessibility"]["status"], "confirmed")

    def test_cancel_retains_partial_results(self):
        ctx = ScanContext()
        def slow(ip):
            while True:
                runtime.pause(0.02)
        with patch.object(recon, "get_ip_info", slow):
            thread = threading.Thread(target=scanner.run_scan, args=("audit.test",), kwargs={"cfg": light_config(enable_ip_info=True), "ctx": ctx, "initial": {"a.audit.test": "8.8.8.8"}})
            thread.start()
            end = time.monotonic() + 1
            while not ctx.results and time.monotonic() < end:
                time.sleep(0.01)
            ctx.cancel()
            thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(ctx.status, "cancelled")
        self.assertEqual(len(ctx.results), 1)

    def test_non_public_address_is_reported_and_scan_stays_complete(self):
        def evidence(host):
            if host.startswith("intranet"):
                return {"addresses": [], "cname_chain": [], "non_public": ["10.0.0.5"]}
            return {"addresses": ["8.8.8.8"], "cname_chain": [], "non_public": []}
        crt = {"fetch_crtsh": lambda d: {"www.audit.test", "intranet.audit.test"}}
        with self.source_mocks(crt), patch.object(runtime, "dns_evidence", evidence):
            ctx = scanner.run_scan("audit.test", cfg=light_config())
        self.assertEqual(ctx.status, "complete")
        row = ctx.results["intranet.audit.test"]
        self.assertEqual(row["non_public"], ["10.0.0.5"])
        self.assertEqual(row["accessibility"]["dns_confirmed"], True)
        self.assertIsNone(row["takeover"])

    def test_failed_guess_does_not_make_scan_partial(self):
        import dns.exception
        def evidence(host):
            if host.startswith("www"):
                raise dns.exception.Timeout()
            return {"addresses": ["8.8.8.8"], "cname_chain": [], "non_public": []}
        with self.source_mocks({"fetch_crtsh": lambda d: set()}), patch.object(runtime, "dns_evidence", evidence):
            ctx = scanner.run_scan("audit.test", cfg=light_config(enable_brute=True, enable_permutations=False))
        self.assertEqual(ctx.status, "complete")

    def test_http_disabled_checks_standard_ports(self):
        ports = []
        with patch.object(recon, "tcp_check", lambda ip, port, timeout: ports.append(port)):
            scanner.run_scan("audit.test", cfg=light_config(enable_tcp=True), initial={"a.audit.test": "8.8.8.8"})
        self.assertEqual(set(ports), {22, 80, 443, 8080, 8443})


class ZoneReportTests(unittest.TestCase):
    def rows(self, cfg, hosts=("ns1.audit.test",)):
        calls = []
        def record(name, value):
            def fn(*args):
                calls.append(name)
                return value
            return fn
        with patch.object(subdomain_enum, "resolve_ip", record("resolve", "8.8.8.8")), \
             patch.object(subdomain_enum, "get_ip_info", record("info", {"org": "AS1 Example"})), \
             patch.object(subdomain_enum, "reverse_dns", record("rdns", "dns.example")), \
             patch.object(subdomain_enum, "check_ssh", record("ssh", "SSH-2.0-OpenSSH")):
            rows = runtime.Runtime(cfg).call(subdomain_enum._zone_rows, list(hosts), True)
        return rows, calls

    def test_disabled_lookups_are_not_performed(self):
        rows, calls = self.rows(light_config())
        self.assertEqual(calls, ["resolve"])
        self.assertEqual(rows["ns1.audit.test"]["ip"], "8.8.8.8")
        self.assertEqual(rows["ns1.audit.test"]["ssh"], "")
        self.assertEqual(rows["ns1.audit.test"]["asn"], "")

    def test_enabled_lookups_populate_the_row(self):
        rows, calls = self.rows(light_config(enable_ip_info=True, enable_rdns=True, enable_tcp=True))
        self.assertEqual(sorted(calls), ["info", "rdns", "resolve", "ssh"])
        row = rows["ns1.audit.test"]
        self.assertEqual((row["asn"], row["asn_name"], row["rdns"]), ("AS1", "Example", "dns.example"))
        self.assertTrue(row["ssh"].startswith("SSH-2.0"))

    def test_one_failing_lookup_keeps_the_table(self):
        def boom(ip):
            raise OSError("no route")
        with patch.object(subdomain_enum, "resolve_ip", lambda host: "8.8.8.8"), \
             patch.object(subdomain_enum, "get_ip_info", boom), \
             patch.object(subdomain_enum, "reverse_dns", lambda ip: "dns.example"):
            rows = runtime.Runtime(light_config(enable_ip_info=True, enable_rdns=True)).call(
                subdomain_enum._zone_rows, ["ns1.audit.test", "ns2.audit.test"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows["ns1.audit.test"]["rdns"], "dns.example")


class CorrectnessTests(unittest.TestCase):
    def test_header_case_and_cname_boundary(self):
        self.assertIn("nginx", _detect_tech({"Server": "nginx"}, ""))
        good = {"addresses": [], "cname_chain": ["x.GITHUB.IO"]}
        bad = {"addresses": [], "cname_chain": ["notgithub.io"]}
        self.assertEqual(recon.check_takeover("a.test", evidence=good)["status"], "suspected")
        self.assertIsNone(recon.check_takeover("a.test", evidence=bad))

    def test_deterministic_markov_and_budget(self):
        found = {f"{s}.audit.test" for s in ("account", "accounts", "backend", "backoffice", "frontend", "frontoffice", "mail", "mailer")}
        kwargs = dict(high_suffixes=[], low_suffixes=[], max_markov_candidates=3)
        first = generate_permutations(found, "audit.test", **kwargs)
        self.assertEqual(first, generate_permutations(found, "audit.test", **kwargs))
        self.assertLessEqual(len(first), 3)
        self.assertEqual(generate_permutations(found, "audit.test", enable_markov=False, **kwargs), [])

    def test_nmap_ipv6_and_empty_ports(self):
        xml = '<nmaprun><host><status state="up"/><address addr="2001:4860:4860::8888" addrtype="ipv6"/><ports/></host></nmaprun>'
        self.assertEqual(_parse_nmap_xml(xml), {"2001:4860:4860::8888": []})

    def test_export_escaping_and_schema(self):
        payload = {"domain": "audit.test", "status": "partial", "results": {"a.audit.test": {"host": "a.audit.test", "org": '=HYPERLINK("bad")', "http": {"title": "</script><script>alert(1)</script>"}}}}
        csv = OutputFormatter.export(payload, "csv")[0]
        self.assertIn("'=HYPERLINK", csv)
        document = OutputFormatter.to_html(payload)
        self.assertNotIn("</script><script>alert", document)
        self.assertIn('report-data', document)
        self.assertEqual(json.loads(OutputFormatter.export(payload, "json")[0])["status"], "partial")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', 'http://169.254.169.254/latest/meta-data/')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        body = gzip.compress(b'x' * 20000) if self.path == '/gzip' else b'x' * 20000
        self.send_response(200)
        if self.path == '/gzip':
            self.send_header('Content-Encoding', 'gzip')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            if self.path == '/slow':
                for byte in body:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.02)
            else:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


class QuietServer(ThreadingHTTPServer):
    """Capped reads close sockets mid-response; that is the behaviour under test."""
    def handle_error(self, request, client_address):
        pass


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = QuietServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_plain_and_compressed_bodies_are_capped(self):
        rt = runtime.Runtime(Config(allow_private_targets=True, max_body_bytes=1024))
        for path in ('/', '/gzip'):
            response = rt.call(network.get, self.base + path)
            self.assertEqual(len(response.content), 1024)
            self.assertTrue(response.truncated)

    def test_absolute_deadline_interrupts_dripping_body(self):
        rt = runtime.Runtime(Config(allow_private_targets=True, http_timeout=2))
        started = time.monotonic()
        with self.assertRaises((TimeoutError, OSError, ValueError)):
            rt.call(network.get, self.base + '/slow', budget=0.15)
        self.assertLess(time.monotonic() - started, 1)

    def test_private_address_and_redirect_policy(self):
        with self.assertRaises(PermissionError):
            network.get(self.base)
        # First hop is an explicitly mocked public endpoint; redirect must be checked again.
        original = network.addresses
        def resolve(host):
            return ['127.0.0.1'] if host == 'public.test' else original(host)
        with patch.object(network, 'addresses', resolve), patch.object(network, 'allowed_ip', lambda ip: ip):
            with self.assertRaises(PermissionError):
                network.get(f'http://public.test:{self.server.server_port}/redirect')


class ApiTests(unittest.TestCase):
    """The HTTP surface: admission, ownership, replay and exports."""

    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("WEB_CONCURRENCY", "1")
        import main
        from fastapi.testclient import TestClient
        cls.main = main
        cls.TestClient = TestClient

    def setUp(self):
        self.main._scans.clear()
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.addCleanup(self.main._scans.clear)

    def fake_scan(self, block=False, status="complete"):
        release = self.release
        def run(domain, cfg=None, ctx=None, **kwargs):
            ctx.emit({"type": "subdomain", "host": "a." + domain, "ip": "8.8.8.8", "source": "crtsh"})
            ctx.emit({"type": "enriched", "host": "a." + domain, "version": 1, "addresses": ["8.8.8.8"],
                      "ports": [443], "accessibility": {"status": "confirmed", "methods": ["https"]}})
            if block:
                while not release.wait(0.02):
                    if ctx.cancelled:
                        ctx.finish("cancelled", ctx.reason)
                        return
            ctx.finish(status, "")
        return patch.object(self.main, "run_scan", run)

    def client(self):
        client = self.TestClient(self.main.app)
        self.addCleanup(client.close)
        return client

    def start(self, client, domain="audit.test", **kwargs):
        response = client.post("/api/scan", json={"domain": domain, **kwargs})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["scan_id"]

    def read_stream(self, client, scan_id, headers=None):
        events, cursors = [], []
        with client.stream("GET", f"/api/stream/{scan_id}", headers=headers or {}) as stream:
            for line in stream.iter_lines():
                if line.startswith("id: "):
                    cursors.append(int(line[4:]))
                elif line.startswith("data: "):
                    events.append(json.loads(line[6:]))
                    if events[-1].get("type") == "done":
                        break
        return events, cursors

    def test_stream_replays_from_cursor_and_exports(self):
        with self.fake_scan():
            client = self.client()
            scan_id = self.start(client)
            events, cursors = self.read_stream(client, scan_id)
            self.assertEqual(events[-1]["type"], "done")
            self.assertTrue(any(e["type"] == "enriched" for e in events))
            replay, _ = self.read_stream(client, scan_id, {"last-event-id": str(cursors[-2])})
            self.assertEqual([e["type"] for e in replay], ["done"])
            snapshot = client.get(f"/api/scan/{scan_id}").json()
            self.assertEqual(snapshot["status"], "complete")
            self.assertIn("a.audit.test", snapshot["results"])
            for fmt, fragment in (("json", "a.audit.test"), ("csv", "a.audit.test"),
                                  ("html", "<table"), ("ndjson", "metadata")):
                export = client.get(f"/api/scan/{scan_id}/export", params={"format": fmt})
                self.assertEqual(export.status_code, 200)
                self.assertIn(fragment, export.text)
            self.assertEqual(client.get(f"/api/scan/{scan_id}/export", params={"format": "exe"}).status_code, 422)

    def test_admission_limit_ownership_and_cancel(self):
        with self.fake_scan(block=True):
            client = self.client()
            scan_id = self.start(client)
            busy = client.post("/api/scan", json={"domain": "second.test"})
            self.assertEqual(busy.status_code, 429)
            stranger = self.client()
            self.assertEqual(stranger.get(f"/api/scan/{scan_id}").status_code, 403)
            self.assertEqual(client.post(f"/api/scan/{scan_id}/cancel").json()["status"], "cancelling")
            job = self.main._scans[scan_id]
            job.thread.join(3)
            self.assertEqual(job.ctx.status, "cancelled")
            self.assertEqual(len(job.ctx.results), 1)

    def test_invalid_domain_and_api_key(self):
        with self.fake_scan():
            client = self.client()
            self.assertEqual(client.post("/api/scan", json={"domain": "not a domain"}).status_code, 400)
            self.assertEqual(client.post("/api/scan", json={"domain": "8.8.8.8"}).status_code, 400)
            with patch.object(self.main, "CFG", Config(api_key="secret")):
                self.assertEqual(client.post("/api/scan", json={"domain": "audit.test"}).status_code, 401)
                allowed = client.post("/api/scan", json={"domain": "audit.test"},
                                      headers={"X-API-Key": "secret"})
                self.assertEqual(allowed.status_code, 200)

    def test_multiple_workers_are_refused(self):
        with patch.dict(os.environ, {"WEB_CONCURRENCY": "4"}):
            with self.assertRaises(RuntimeError):
                with self.TestClient(self.main.app):
                    pass


class CliTests(unittest.TestCase):
    def test_profile_reaches_engine_and_reports_are_written(self):
        import cli
        seen = {}
        def run(domain, cfg=None, ctx=None, **kwargs):
            seen["cfg"] = cfg
            ctx.emit({"type": "enriched", "host": "a." + domain, "version": 1, "org": "Example"})
            ctx.finish("partial", "one source was incomplete")
        with tempfile.TemporaryDirectory() as directory, patch.object(cli, "run_scan", run):
            report = os.path.join(directory, "report.csv")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = cli.main(["audit.test", "--quick", "--no-shodan", "--threads", "8",
                                 "--output", report])
            self.assertEqual(code, 0)
            self.assertIn("a.audit.test", Path(report).read_text(encoding="utf-8"))
        self.assertEqual(seen["cfg"].profile, "fast")
        self.assertFalse(seen["cfg"].enable_nmap or seen["cfg"].enable_shodan)
        self.assertEqual(seen["cfg"].max_workers, 8)
        self.assertIn("partial", output.getvalue())


class FrontendTests(unittest.TestCase):
    """The browser must stay able to parse and understand what the backend emits."""

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def read(self, *parts, encoding="utf-8"):
        return Path(self.root, *parts).read_text(encoding=encoding)

    def test_app_script_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        check = subprocess.run([node, "--check", os.path.join(self.root, "static", "app.js")],
                               capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_every_emitted_event_type_is_handled(self):
        app = self.read("static", "app.js")
        sources = self.read("scanner.py") + self.read("context.py")
        emitted = set(re.findall(r'"type":\s*"(\w+)"', sources))
        self.assertIn("enriched", emitted)
        self.assertEqual({kind for kind in emitted if f"'{kind}'" not in app}, set())

    def test_page_loads_the_script_and_offers_cancel(self):
        page = self.read("static", "index.html", encoding="utf-8-sig")
        self.assertIn('src="/static/app.js"', page)
        self.assertIn('id="cancel-btn"', page)


if __name__ == '__main__':
    unittest.main()
