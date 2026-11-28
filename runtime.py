"""Cancellation-aware operations, shared DNS limits and TTL caches."""
import contextvars
import ipaddress
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from config import Config

_current = contextvars.ContextVar("scan_runtime", default=None)
_http_limits_lock = threading.Lock()
_http_limits = {}


class ContextExecutor(ThreadPoolExecutor):
    def submit(self, fn, /, *args, **kwargs):
        context = contextvars.copy_context()
        return super().submit(context.run, fn, *args, **kwargs)


class Runtime:
    def __init__(self, cfg=None, ctx=None):
        self.cfg = cfg or Config()
        self.ctx = ctx
        with _http_limits_lock:
            self.http_slots = _http_limits.setdefault(self.cfg.max_http_workers, threading.BoundedSemaphore(self.cfg.max_http_workers))
        self.lock = threading.Lock()
        self.metrics = {}

    def count(self, name, amount=1):
        with self.lock:
            self.metrics[name] = self.metrics.get(name, 0) + amount

    def call(self, fn, *args, budget=None, **kwargs):
        end = time.monotonic() + (budget or self.cfg.host_timeout)
        if self.ctx:
            end = min(end, self.ctx.deadline)
        token = _current.set((self, end))
        try:
            check()
            return fn(*args, **kwargs)
        finally:
            _current.reset(token)


_default = Runtime()


def runtime():
    value = _current.get()
    return value[0] if value else _default


def config():
    return runtime().cfg


def remaining(cap=None):
    check()
    value = _current.get()
    result = max(0.001, value[1] - time.monotonic()) if value else (cap or config().host_timeout)
    return min(result, cap) if cap is not None else result


def check():
    value = _current.get()
    if value:
        rt, deadline = value
        if rt.ctx:
            rt.ctx.check()
        if time.monotonic() >= deadline:
            raise TimeoutError("Operation deadline exceeded")


def pause(seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        check()
        time.sleep(min(0.05, end - time.monotonic()))


@contextmanager
def slot(semaphore):
    while not semaphore.acquire(timeout=0.05):
        check()
    try:
        check()
        yield
    finally:
        semaphore.release()


class TTLCache:
    """One active producer per key; failures never become cached successes."""
    def __init__(self, size=5000):
        self.lock = threading.Lock()
        self.data = OrderedDict()
        self.flights = {}
        self.size = size

    def get(self, key, producer, ttl=300):
        with self.lock:
            value = self.data.get(key)
            if value and value[0] > time.monotonic():
                self.data.move_to_end(key)
                runtime().count("cache_hits")
                return value[1]
            self.data.pop(key, None)
            future = self.flights.get(key)
            owner = future is None
            if owner:
                future = self.flights[key] = Future()
        if not owner:
            runtime().count("coalesced_requests")
            while not future.done():
                pause(0.02)
            exc = future.exception()
            if isinstance(exc, (TimeoutError, InterruptedError)):
                # That was the producer's budget, not ours: produce it ourselves.
                return self.get(key, producer, ttl)
            return future.result()
        try:
            runtime().count("cache_misses")
            result = producer()
            with self.lock:
                if ttl > 0:
                    self.data[key] = (time.monotonic() + ttl, result)
                    while len(self.data) > self.size:
                        self.data.popitem(last=False)
            future.set_result(result)
            return result
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self.lock:
                self.flights.pop(key, None)


class DNSService:
    def __init__(self, cfg):
        self.resolver = dns.resolver.Resolver()
        self.resolver.cache = dns.resolver.LRUCache(max_size=20000)
        self.slots = threading.BoundedSemaphore(min(cfg.max_workers, cfg.max_dns_workers))
        self.lock = threading.Lock()
        self.rate, self.burst = cfg.dns_rate, cfg.dns_burst
        self.tokens = float(self.burst)
        self.last = time.monotonic()
        self.flights = TTLCache()

    def token(self):
        if self.rate <= 0:
            return
        while True:
            check()
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.burst, self.tokens + (now - self.last) / self.rate)
                self.last = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
            pause(min(self.rate, 0.05))

    def resolve(self, name, rdtype="A", **kwargs):
        name = dns.name.from_text(str(name))
        kind = dns.rdatatype.from_text(rdtype) if isinstance(rdtype, str) else rdtype
        def query():
            with slot(self.slots):
                self.token()
                runtime().count("dns_queries")
                return self.resolver.resolve(name, kind, lifetime=remaining(config().dns_timeout), **kwargs)
        return self.flights.get((name, kind, tuple(sorted(kwargs.items()))), query, ttl=0)


_dns_lock = threading.Lock()
_dns_services = {}


def resolver():
    cfg = config()
    key = (cfg.max_workers, cfg.max_dns_workers, cfg.dns_rate, cfg.dns_burst)
    with _dns_lock:
        if key not in _dns_services:
            _dns_services[key] = DNSService(cfg)
        return _dns_services[key]


def validate_domain(value):
    domain = value.strip().lower().rstrip(".").encode("idna").decode("ascii")
    if len(domain) > 253 or "." not in domain or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in domain.split(".")
    ):
        raise ValueError("Invalid domain")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("Enter a domain, not an IP address")


def allowed_ip(ip):
    address = ipaddress.ip_address(ip)
    if not config().allow_private_targets and not address.is_global:
        raise PermissionError("Target address is not public")
    return str(address)


def _resolved(host):
    values = []
    failures = []
    for kind in ("A", "AAAA"):
        try:
            values.extend(str(a) for a in resolver().resolve(host, kind))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except dns.exception.DNSException as exc:
            failures.append(exc)
    if not values and failures:
        raise failures[0]
    return list(dict.fromkeys(values))


def addresses(host):
    try:
        return [allowed_ip(host)]
    except ValueError:
        pass
    # Reject mixed public/private answers too, and connect only to these IPs.
    return [allowed_ip(ip) for ip in _resolved(host)]


def dns_evidence(host):
    ips, non_public = [], []
    for ip in _resolved(host):
        try:
            ips.append(allowed_ip(ip))
        except PermissionError:
            non_public.append(ip)
    chain = []
    seen = {host}
    current = host
    for _ in range(8):
        check()
        try:
            answer = resolver().resolve(current, "CNAME")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            break
        current = str(answer[0].target).rstrip(".").lower()
        if current in seen:
            break
        seen.add(current)
        chain.append(current)
    return {"addresses": ips, "cname_chain": chain, "non_public": non_public}
