from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import time


@dataclass(slots=True, frozen=True)
class Decision:
    action: str
    score: float
    reason: str


class ReputationEngine:
    def __init__(
        self,
        observe_below: float,
        rate_limit_at: float,
        ban_at: float,
        honeypot_ban_at: float,
        decay_points_per_day: float,
        temporary_ban_seconds: int,
        allowlist_ips: tuple[str, ...],
        allowlist_cidrs: tuple[str, ...],
        refuse_reserved: bool,
        decay_mode: str = "linear",
        half_life_seconds: float = 86400.0,
    ) -> None:
        self.observe_below = observe_below
        self.rate_limit_at = rate_limit_at
        self.ban_at = ban_at
        self.honeypot_ban_at = honeypot_ban_at
        self.decay_points_per_day = decay_points_per_day
        self.decay_mode = str(decay_mode).strip().lower()
        self.half_life_seconds = float(half_life_seconds)
        if self.decay_mode not in {"linear", "half_life"}:
            raise ValueError("decay_mode must be linear or half_life")
        if self.half_life_seconds <= 0:
            raise ValueError("half_life_seconds must be > 0")
        self.temporary_ban_seconds = temporary_ban_seconds
        self.allow_ips = {ipaddress.ip_address(x) for x in allowlist_ips}
        self.allow_nets = [ipaddress.ip_network(x, strict=False) for x in allowlist_cidrs]
        self.refuse_reserved = refuse_reserved
        self._cgnat = ipaddress.ip_network("100.64.0.0/10")

    def safe_to_block(self, ip: str) -> bool:
        obj = ipaddress.ip_address(ip)
        if obj in self.allow_ips or any(obj in net for net in self.allow_nets):
            return False
        if self.refuse_reserved and (
            obj.is_unspecified or obj.is_loopback or obj.is_private or obj.is_link_local
            or obj.is_multicast or obj.is_reserved or (obj.version == 4 and obj in self._cgnat)
        ):
            return False
        return True

    def apply_decay(self, score: float, last_seen: float, now: float | None = None) -> float:
        now = time.time() if now is None else now
        elapsed = max(0.0, now - last_seen)
        if self.decay_mode == "half_life":
            import math
            return max(0.0, score * math.pow(2.0, -elapsed / self.half_life_seconds))
        elapsed_days = elapsed / 86400.0
        return max(0.0, score - elapsed_days * self.decay_points_per_day)

    def decide(
        self,
        *,
        ip: str,
        score: float,
        last_seen: float,
        pattern: str,
        now: float | None = None,
    ) -> Decision:
        now = time.time() if now is None else now
        effective = self.apply_decay(score, last_seen, now)
        if pattern == "honeypot_hit" and effective >= self.honeypot_ban_at and self.safe_to_block(ip):
            return Decision("TEMP_BAN", effective, pattern)
        if effective >= self.ban_at and self.safe_to_block(ip):
            return Decision("TEMP_BAN", effective, pattern)
        if effective >= self.rate_limit_at:
            return Decision("RATE_LIMIT", effective, pattern)
        return Decision("OBSERVE", effective, pattern)
