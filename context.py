"""Thread-safe results with bounded, replayable events."""
import copy
import queue
import threading
import time
from collections import deque

class ScanContext:
    def __init__(self, q=None, history=2000, timeout=300):
        self._q = q
        self._cancel = threading.Event()
        self._lock = threading.RLock()
        self.events = deque(maxlen=history)
        self.sequence = 0
        self.started = time.monotonic()
        self.deadline = self.started + timeout
        self.status = "running"
        self.reason = ""
        self.total = self.completed = 0
        self.results = {}
        self.discoveries = {}
        self.dns = {}
        self.whois = {}
        self.metrics = {}
        self.warnings = deque(maxlen=100)
        self.found = set()
        self.resolved = {}

    def emit(self, data):
        with self._lock:
            kind = data.get("type")
            if kind == "enriched":
                self.results[data["host"]] = copy.deepcopy(data)
            elif kind == "subdomain":
                self.discoveries[data["host"]] = copy.deepcopy(data)
            elif kind == "dns":
                self.dns.update(copy.deepcopy(data["data"]))
            elif kind == "whois":
                self.whois = copy.deepcopy(data["data"])
            elif kind == "warning":
                self.warnings.append(data.get("message", ""))
            self.sequence += 1
            self.events.append((self.sequence, copy.deepcopy(data)))
        if self._q is not None:
            try:
                self._q.put_nowait(data)
            except queue.Full:
                self.cancel("Consumer queue is full")

    def finish(self, status="complete", message=""):
        with self._lock:
            if self.status != "running":
                return
            self.status = status
            self.reason = message
            self.metrics["elapsed_seconds"] = round(time.monotonic() - self.started, 3)
            self.emit({"type": "done", "status": status, "message": message,
                       "total": len(self.discoveries), "metrics": self.metrics})
        if self._q is not None:
            try:
                self._q.put_nowait(None)
            except queue.Full:
                pass

    def snapshot(self):
        with self._lock:
            return copy.deepcopy({"type": "snapshot", "sequence": self.sequence,
                "status": self.status, "message": self.reason,
                "results": self.results, "discoveries": self.discoveries,
                "dns": self.dns, "whois": self.whois,
                "metrics": self.metrics, "warnings": list(self.warnings)})

    def since(self, sequence):
        with self._lock:
            if self.events and sequence < self.events[0][0] - 1:
                snapshot = self.snapshot()
                return [(snapshot["sequence"], snapshot)]
            return [(n, copy.deepcopy(e)) for n, e in self.events if n > sequence]

    def cancel(self, reason="Cancelled by user"):
        if self.status != "running":
            return
        self.reason = reason
        self._cancel.set()

    @property
    def cancelled(self):
        return self._cancel.is_set()

    def check(self):
        if self.cancelled:
            raise InterruptedError(self.reason)
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Scan deadline exceeded")

    def inc_total(self, n=1):
        with self._lock:
            self.total += n

    def inc_done(self, n=1):
        with self._lock:
            self.completed += n

    @property
    def progress_pct(self):
        with self._lock:
            return round(self.completed / self.total * 100, 1) if self.total else 0
