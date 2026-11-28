"""Bounded HTTP reads, pinned destination addresses, and isolated connection pools."""
import http.client
import json
import select
import socket
import ssl
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit
import zlib

import requests
from requests.structures import CaseInsensitiveDict
from runtime import addresses, allowed_ip, check, config, remaining, runtime, slot

_local = threading.local()
_watch_lock = threading.Lock()
_watched = {}


def _watchdog():
    while True:
        time.sleep(0.05)
        with _watch_lock:
            items = list(_watched.items())
        for sock, (deadline, ctx) in items:
            if time.monotonic() >= deadline or (ctx and ctx.cancelled):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


threading.Thread(target=_watchdog, daemon=True, name="network-deadlines").start()


@contextmanager
def watch_socket(sock):
    with _watch_lock:
        _watched[sock] = (time.monotonic() + remaining(), runtime().ctx)
    try:
        yield
        check()
    finally:
        with _watch_lock:
            _watched.pop(sock, None)


def connect(ip, port, timeout=None):
    allowed_ip(ip)
    check()
    return socket.create_connection((ip, port), timeout=remaining(timeout or config().connect_timeout))


def tls_context(verify):
    name = "verified_tls" if verify else "inspection_tls"
    if not hasattr(_local, name):
        ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        setattr(_local, name, ctx)
    return getattr(_local, name)


@dataclass
class Response:
    status_code: int
    headers: CaseInsensitiveDict
    content: bytes
    url: str
    history: list = field(default_factory=list)
    truncated: bool = False

    @property
    def text(self):
        return self.content.decode("utf-8", errors="replace")

    def json(self):
        if self.truncated:
            raise ValueError("Source response exceeded byte budget")
        return json.loads(self.content)

    def raise_for_status(self):
        if self.status_code >= 400:
            error = requests.HTTPError(f"HTTP {self.status_code}")
            error.response = self
            raise error


def _connection(scheme, host, port, ip, verify):
    if not hasattr(_local, "connections"):
        _local.connections = OrderedDict()
    key = (scheme, host, port, ip, verify)
    conn = _local.connections.pop(key, None)
    if conn is None:
        conn = http.client.HTTPConnection(ip, port, timeout=remaining(config().connect_timeout))
    _local.connections[key] = conn
    if conn.sock is not None and select.select([conn.sock], [], [], 0)[0]:
        conn.close()  # readable while idle: the server closed it
    while len(_local.connections) > 8:
        _local.connections.popitem(last=False)[1].close()
    if conn.sock is None:
        conn.sock = connect(ip, port)
        if scheme == "https":
            try:
                conn.sock = tls_context(verify).wrap_socket(conn.sock, server_hostname=host)
            except BaseException:
                conn.close()
                raise
    conn.sock.settimeout(remaining(config().http_timeout))
    return conn


def get(url, *, timeout=None, headers=None, verify=True, allow_redirects=True,
        source=False, max_bytes=None, **unused):
    """No ambient proxies/cookies. Every hop is checked and connected by IP."""
    cfg = config()
    cap = max_bytes or (cfg.max_source_bytes if source else cfg.max_body_bytes)
    history = []
    with slot(runtime().http_slots):
        for hop in range(4):
            check()
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("Unsupported HTTP URL")
            host = parsed.hostname.encode("idna").decode("ascii")
            ips = addresses(host)
            if not ips:
                raise OSError("Host has no public addresses")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            conn = None
            last_error = None
            for ip in ips:
                try:
                    conn = _connection(parsed.scheme, host, port, ip, verify)
                    break
                except OSError as exc:
                    last_error = exc
            if conn is None:
                raise last_error or OSError("Connection failed")
            authority = f"[{host}]" if ":" in host else host
            if port != (443 if parsed.scheme == "https" else 80):
                authority += f":{port}"
            request_headers = {"Host": authority, "User-Agent": cfg.user_agent, "Accept-Encoding": "gzip, deflate"}
            request_headers.update(headers or {})
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            try:
                with watch_socket(conn.sock):
                    conn.sock.settimeout(remaining(timeout or cfg.http_timeout))
                    conn.request("GET", path, headers=request_headers)
                    raw = conn.getresponse()
                    response_headers = CaseInsensitiveDict(raw.getheaders())
                    # Redirect bodies need not be downloaded.
                    if raw.status in (301, 302, 303, 307, 308) and response_headers.get("Location") and allow_redirects:
                        response = Response(raw.status, response_headers, b"", url)
                        history.append(response)
                        raw.close()
                        conn.close()
                        if hop == 3:
                            raise ValueError("Redirect limit exceeded")
                        url = urljoin(url, response_headers["Location"])
                        continue
                    encoding = response_headers.get("Content-Encoding", "").lower()
                    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else (zlib.decompressobj() if encoding == "deflate" else None)
                    if encoding not in ("", "identity", "gzip", "deflate"):
                        raise ValueError("Unsupported content encoding")
                    chunks, count, wire = [], 0, 0
                    truncated = False
                    while True:
                        check()
                        chunk = raw.read1(min(8192, cap + 1 - count))
                        if not chunk:
                            break
                        wire += len(chunk)
                        decoded = decoder.decompress(chunk, cap + 1 - count) if decoder else chunk
                        chunks.append(decoded)
                        count += len(decoded)
                        if count > cap or wire > cap * 2:
                            truncated = True
                            break
                    raw.close()
                    if truncated:
                        conn.close()
                    runtime().count("http_requests")
                    runtime().count("http_bytes", min(count, cap))
                    return Response(raw.status, response_headers, b"".join(chunks)[:cap], url, history, truncated)
            except BaseException:
                conn.close()
                raise
    raise ValueError("Redirect limit exceeded")


class SourceSession:
    def get(self, url, **kwargs):
        return get(url, source=True, **kwargs)
