from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import ipaddress
import re
from urllib.parse import unquote

from .events import Event

SQLI_RE = re.compile(r"(?:union\s+select|sleep\s*\(|benchmark\s*\(|\bor\s+1\s*=\s*1\b)", re.I)
TRAVERSAL_RE = re.compile(r"(?:\.\./|%2e%2e%2f|%252e)", re.I)
ADMIN_TARGET_RE = re.compile(r"/user/update/1(?:/|$)", re.I)

PATTERN_BITS = {
    "honeypot_hit": 1 << 0,
    "ssh_bruteforce": 1 << 1,
    "rate_spike": 1 << 2,
    "admin_config_probe": 1 << 3,
    "admin_targeting": 1 << 4,
    "sqli_probe": 1 << 5,
    "path_traversal_probe": 1 << 6,
    "scan_burst": 1 << 7,
    "distributed_burst": 1 << 8,
    "telemetry_flood": 1 << 9,
}

SCAN_BITS = 4096
SUBNET_BITS = 2048


@dataclass(slots=True)
class PatternResult:
    name: str
    score_delta: float
    confidence: float


@dataclass(slots=True)
class SketchState:
    start: float
    last_seen: float
    bits_a: int = 0
    bits_b: int = 0
    events: int = 0

    def distinct_estimate(self) -> int:
        return min(self.bits_a.bit_count(), self.bits_b.bit_count())


class _SketchStore:
    def __init__(self, max_keys: int, bits: int, secret: bytes) -> None:
        self.max_keys = max_keys
        self.bits = bits
        self.secret = secret
        self.data: OrderedDict[str, SketchState] = OrderedDict()

    def state(self, key: str, now: float, window: int) -> SketchState:
        state = self.data.get(key)
        if state is None or now < state.start or now - state.start >= window:
            state = SketchState(start=now, last_seen=now)
            self.data[key] = state
        else:
            state.last_seen = now
        self.data.move_to_end(key)
        while len(self.data) > self.max_keys:
            self.data.popitem(last=False)
        return state

    def mark(self, state: SketchState, value: str) -> bool:
        digest = hashlib.blake2b(value.encode("utf-8", "ignore"), digest_size=16, key=self.secret).digest()
        a = int.from_bytes(digest[:8], "big") % self.bits
        b = int.from_bytes(digest[8:], "big") % self.bits
        before = state.distinct_estimate()
        state.bits_a |= 1 << a
        state.bits_b |= 1 << b
        state.events += 1
        return state.distinct_estimate() > before

    def cleanup(self, now: float, ttl: int) -> None:
        cutoff = now - ttl * 2
        for key, value in list(self.data.items()):
            if value.last_seen < cutoff:
                self.data.pop(key, None)


class PatternEngine:
    def __init__(self, scan_limit: int = 20, scan_window: int = 5, subnet_limit: int = 10,
                 subnet_window: int = 600, max_keys: int = 10000, sketch_secret: bytes | None = None) -> None:
        self.scan_limit = scan_limit
        self.scan_window = scan_window
        self.subnet_limit = subnet_limit
        self.subnet_window = subnet_window
        self.secret = sketch_secret or hashlib.sha256(b"agentix-dev-default").digest()
        self.ip_paths = _SketchStore(max_keys, SCAN_BITS, self.secret)
        self.subnets = _SketchStore(max(1, max_keys // 2 + 1), SUBNET_BITS, self.secret[::-1])
        self.rate_state: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self.rate_limit = 50
        self.rate_window = 60

    @staticmethod
    def subnet_key(ip: str) -> str:
        obj = ipaddress.ip_address(ip)
        if obj.version == 4:
            network_int = int(obj) & 0xFFFFFF00
            return f"{ipaddress.IPv4Address(network_int)}/24"
        network_int = (int(obj) >> 64) << 64
        return f"{ipaddress.IPv6Address(network_int)}/64"

    def classify(self, event: Event) -> list[PatternResult]:
        out: list[PatternResult] = []
        weights = {
            "honeypot_hit": (100, 1.0),
            "ssh_bruteforce": (40, 0.95),
            "rate_spike": (20, 0.90),
            "admin_config_probe": (30, 0.85),
            "admin_targeting": (60, 0.90),
            "sqli_probe": (40, 0.80),
            "path_traversal_probe": (35, 0.80),
            "telemetry_flood": (15, 0.90),
        }
        if event.hinted_pattern in weights:
            delta, confidence = weights[event.hinted_pattern]
            out.append(PatternResult(event.hinted_pattern, delta, confidence))

        if event.source == "honeypot_port" and not any(p.name == "honeypot_hit" for p in out):
            out.append(PatternResult("honeypot_hit", 100, 1.0))
        # SSH telemetry is already classified by SshSensor. Do not infer
        # bruteforce from the mere fact that a successful login exists.
        # This prevents ssh_login_success from becoming a 40-point attack signal.

        if event.source == "system_load":
            # Host pressure is an operational signal, not an attacker identity.
            return out

        path = unquote(event.path[:256])
        lower = path.lower()
        if ("/admin/config" in lower or "/debug/env" in lower) and not any(p.name == "admin_config_probe" for p in out):
            out.append(PatternResult("admin_config_probe", 30, 0.85))
        if ADMIN_TARGET_RE.search(path) and not any(p.name == "admin_targeting" for p in out):
            out.append(PatternResult("admin_targeting", 60, 0.90))
        if SQLI_RE.search(path) and not any(p.name == "sqli_probe" for p in out):
            out.append(PatternResult("sqli_probe", 40, 0.80))
        if TRAVERSAL_RE.search(path) and not any(p.name == "path_traversal_probe" for p in out):
            out.append(PatternResult("path_traversal_probe", 35, 0.80))

        if event.source == "honey_api":
            state = self.rate_state.get(event.ip)
            if state is None or event.ts - state[0] >= self.rate_window:
                state = (event.ts, 0)
            count = state[1] + 1
            self.rate_state[event.ip] = (state[0], count)
            self.rate_state.move_to_end(event.ip)
            while len(self.rate_state) > max(1, self.ip_paths.max_keys):
                self.rate_state.popitem(last=False)
            if count > self.rate_limit:
                out.append(PatternResult("rate_spike", 20, 0.90))

            if event.path:
                state = self.ip_paths.state(event.ip, event.ts, self.scan_window)
                self.ip_paths.mark(state, event.path)
                if state.distinct_estimate() >= self.scan_limit:
                    out.append(PatternResult("scan_burst", 20, 0.90))
                    self.ip_paths.data.pop(event.ip, None)

        if event.source in {"honey_api", "honeypot_port"}:
            subnet = self.subnet_key(event.ip)
            state = self.subnets.state(subnet, event.ts, self.subnet_window)
            self.subnets.mark(state, event.ip)
            if state.distinct_estimate() >= self.subnet_limit:
                out.append(PatternResult("distributed_burst", 15, 0.85))
                self.subnets.data.pop(subnet, None)
        return out

    def cleanup(self, now: float) -> None:
        self.ip_paths.cleanup(now, self.scan_window)
        self.subnets.cleanup(now, self.subnet_window)
        cutoff = now - self.rate_window * 2
        for ip, state in list(self.rate_state.items()):
            if state[0] < cutoff:
                self.rate_state.pop(ip, None)
