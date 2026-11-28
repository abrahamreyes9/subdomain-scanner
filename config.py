"""Validated configuration shared by web and CLI."""
import json
import math
import os
from dataclasses import asdict, dataclass, field, replace
from typing import get_args, get_origin, get_type_hints

@dataclass
class Config:
    max_workers: int = 100
    max_dns_workers: int = 100
    max_http_workers: int = 32
    enrich_threads: int = 64
    max_active_scans: int = 1
    pending_multiplier: int = 2
    dns_rate: float = 0.0
    dns_burst: int = 50
    dns_timeout: float = 3.0
    wayback_delay: float = 1.0
    http_timeout: float = 3.0
    connect_timeout: float = 1.5
    source_timeout: float = 25.0
    host_timeout: float = 15.0
    scan_timeout: float = 300.0
    retry_backoff: list[float] = field(default_factory=lambda: [1.0, 2.0])
    max_body_bytes: int = 65536
    max_source_bytes: int = 8388608
    max_candidates: int = 20000
    max_permutations: int = 10000
    max_wayback: int = 50000
    max_nsec_hops: int = 2000
    max_markov_candidates: int = 500
    nmap_top_ports: int = 20
    nmap_batch_size: int = 32
    nmap_timeout: float = 30.0
    metadata_ttl: float = 300.0
    retention_seconds: float = 600.0
    disconnect_grace: float = 15.0
    event_history: int = 2000
    enable_wayback: bool = True
    enable_permutations: bool = True
    enable_tech_fingerprint: bool = True
    enable_nmap: bool = True
    enable_nsec_walk: bool = True
    enable_markov: bool = True
    enable_brute: bool = True
    enable_passive: bool = True
    enable_whois: bool = True
    enable_axfr: bool = True
    enable_http: bool = True
    enable_ssl: bool = True
    enable_rdns: bool = True
    enable_shodan: bool = True
    enable_ip_info: bool = True
    enable_ping: bool = False
    enable_tcp: bool = True
    allow_private_targets: bool = False
    require_api_key: bool = False
    shodan_key: str = ""
    api_key: str = ""
    user_agent: str = "SubDomainScout/3.0"
    profile: str = "balanced"
    high_value_suffixes: list[str] = field(default_factory=lambda: ["dev", "prod", "test", "staging", "internal", "api", "admin"])
    low_value_suffixes: list[str] = field(default_factory=lambda: ["1", "2", "3", "old", "new"])
    permutation_separators: list[str] = field(default_factory=lambda: ["-", ""])

    def with_profile(self, profile):
        if profile not in ("fast", "balanced", "deep"):
            raise ValueError("profile must be fast, balanced, or deep")
        cfg = replace(self, profile=profile)
        if profile == "fast":
            cfg.enable_nmap = cfg.enable_nsec_walk = cfg.enable_wayback = False
            cfg.max_permutations = min(cfg.max_permutations, 1000)
        elif profile == "deep":
            cfg.source_timeout = max(cfg.source_timeout, 60.0)
            cfg.scan_timeout = max(cfg.scan_timeout, 900.0)
        return cfg

    @classmethod
    def load(cls, path=None):
        values = {}
        path = path or os.getenv("SCANNER_CONFIG")
        if path:
            with open(path, encoding="utf-8") as fp:
                values = json.load(fp)
            if not isinstance(values, dict):
                raise ValueError("Configuration must be a JSON object")
        hints = get_type_hints(cls)
        unknown = values.keys() - hints.keys()
        if unknown:
            raise ValueError(f"Unknown configuration fields: {', '.join(sorted(unknown))}")
        values.update({k: os.environ[k.upper()] for k in hints if k.upper() in os.environ})
        def convert(value, typ):
            if get_origin(typ) is list:
                parts = value.split(",") if isinstance(value, str) else value
                if not isinstance(parts, list):
                    raise ValueError("expected list")
                return [convert(v, get_args(typ)[0]) for v in parts]
            if typ is bool:
                if isinstance(value, bool):
                    return value
                if str(value).lower() in ("true", "1", "yes"):
                    return True
                if str(value).lower() in ("false", "0", "no"):
                    return False
                raise ValueError("expected boolean")
            if typ in (int, float) and isinstance(value, bool):
                raise ValueError("expected number")
            if typ is int and isinstance(value, float) and not value.is_integer():
                raise ValueError("expected integer")
            return typ(value)
        for name, value in list(values.items()):
            try:
                values[name] = convert(value, hints[name])
            except (ValueError, TypeError):
                raise ValueError(f"Invalid configuration value for {name}") from None
        if "max_workers" in values and "max_dns_workers" not in values:
            values["max_dns_workers"] = values["max_workers"]
        values.setdefault("shodan_key", os.getenv("SHODAN_API_KEY", ""))
        cfg = cls(**values)
        cfg.require_valid()
        # The profile is applied once, by the caller, to this unprofiled base.
        return cfg

    def validate(self):
        errors = []
        nonnegative = {"dns_rate", "wayback_delay", "max_permutations", "max_markov_candidates"}
        for key, value in asdict(self).items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if not math.isfinite(value) or (value < 0 if key in nonnegative else value <= 0):
                    errors.append(f"{key} must be {'nonnegative' if key in nonnegative else 'positive'} and finite")
        for key in ("max_workers", "max_dns_workers", "max_http_workers", "enrich_threads"):
            if getattr(self, key) > 256:
                errors.append(f"{key} must be <= 256")
        if self.nmap_top_ports > 65535:
            errors.append("nmap_top_ports must be <= 65535")
        if any(not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0 for v in self.retry_backoff):
            errors.append("retry_backoff must contain nonnegative finite numbers")
        if self.profile not in ("fast", "balanced", "deep"):
            errors.append("profile must be fast, balanced, or deep")
        if "\r" in self.user_agent or "\n" in self.user_agent:
            errors.append("user_agent must be a single line")
        return errors

    def require_valid(self):
        errors = self.validate()
        if errors:
            raise ValueError("; ".join(errors))

    def public_dict(self):
        return {k: v for k, v in asdict(self).items() if k not in ("api_key", "shodan_key")}
