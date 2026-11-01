from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import json
import math
import time
from typing import Any

MAX_EVENT_BYTES = 8192
MAX_PATH = 256
MAX_METHOD = 16
MAX_HINT = 64
MAX_HASH = 16
MAX_UA_HASH = 12
MAX_BYTES_IN = 1_000_000

ALLOWED_SOURCES = {
    "honey_api",
    "honeypot_port",
    "ssh",
    "system_load",
}

CRITICAL_HINTS = {
    "sqli_probe",
    "path_traversal_probe",
    "admin_targeting",
    "admin_config_probe",
}


@dataclass(slots=True, frozen=True)
class Event:
    ts: float
    source: str
    ip: str
    method: str = ""
    path: str = ""
    status: int = 0
    bytes_in: int = 0
    body_sha256: str = ""
    user_agent_hash: str = ""
    hinted_pattern: str = ""
    # Internal-only transport markers are never serialized or accepted from sockets.
    trusted_internal: bool = False

    def validate(self) -> None:
        if self.source not in ALLOWED_SOURCES:
            if not (self.source == "transport" and self.trusted_internal):
                raise ValueError("unsupported event source")
        ipaddress.ip_address(self.ip)
        if not isinstance(self.ts, (int, float)) or not math.isfinite(float(self.ts)) or self.ts <= 0:
            raise ValueError("invalid timestamp")
        if not isinstance(self.method, str) or len(self.method) > MAX_METHOD:
            raise ValueError("invalid method")
        if not isinstance(self.path, str) or len(self.path) > MAX_PATH:
            raise ValueError("invalid path")
        if not isinstance(self.hinted_pattern, str) or len(self.hinted_pattern) > MAX_HINT:
            raise ValueError("invalid hinted pattern")
        if not isinstance(self.status, int) or not 0 <= self.status <= 999:
            raise ValueError("invalid status")
        if not isinstance(self.bytes_in, int) or not 0 <= self.bytes_in <= MAX_BYTES_IN:
            raise ValueError("invalid input size")
        if self.body_sha256 and len(self.body_sha256) != MAX_HASH:
            raise ValueError("invalid body hash")
        if self.user_agent_hash and len(self.user_agent_hash) != MAX_UA_HASH:
            raise ValueError("invalid user-agent hash")

    def to_json(self) -> str:
        self.validate()
        if self.trusted_internal:
            raise ValueError("internal event cannot be serialized")
        data = asdict(self)
        data.pop("trusted_internal", None)
        payload = json.dumps(data, separators=(",", ":"), sort_keys=True)
        if len(payload.encode("utf-8")) > MAX_EVENT_BYTES:
            raise ValueError("serialized event too large")
        return payload

    @classmethod
    def from_json(cls, payload: str | bytes) -> "Event":
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        if len(raw) > MAX_EVENT_BYTES:
            raise ValueError("event too large")
        data: Any = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("event must be an object")
        allowed = {
            "ts", "source", "ip", "method", "path", "status", "bytes_in",
            "body_sha256", "user_agent_hash", "hinted_pattern",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError("unsupported event fields")
        event = cls(**{key: data[key] for key in allowed if key in data})
        event.validate()
        return event


def classify_honey_lane(hinted_pattern: str, path: str = "") -> str:
    value = hinted_pattern.strip().lower()
    if value in CRITICAL_HINTS:
        return "honey_critical"
    p = path.lower()
    if any(token in p for token in ("/debug/env", "/api/v2/admin/config", "../", "%2e%2e%2f")):
        return "honey_critical"
    return "normal"


def make_honey_event_from_metadata(
    *,
    ip: str,
    method: str,
    path: str,
    status: int,
    bytes_in: int,
    body_sha256: str,
    user_agent: str | None,
    hinted_pattern: str = "",
) -> Event:
    # Query strings are intentionally discarded from persistent/transport state.
    safe_path = path.split("?", 1)[0][:MAX_PATH]
    event = Event(
        ts=time.time(),
        source="honey_api",
        ip=str(ipaddress.ip_address(ip)),
        method=method.upper()[:MAX_METHOD],
        path=safe_path,
        status=int(status),
        bytes_in=min(max(int(bytes_in), 0), MAX_BYTES_IN),
        body_sha256=body_sha256[:MAX_HASH],
        user_agent_hash=(
            hashlib.sha256((user_agent or "").encode("utf-8", "ignore")).hexdigest()[:MAX_UA_HASH]
            if user_agent else ""
        ),
        hinted_pattern=hinted_pattern[:MAX_HINT],
    )
    event.validate()
    return event
