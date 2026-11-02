from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
import datetime as dt
import heapq
import ipaddress
import logging
import os
import threading
import time

from .buffer import RollingBuffer
from .events import Event
from .firewall import NftFirewall
from .patterns import PatternEngine, PatternResult
from .reputation import ReputationEngine
from .runtime import systemd_status, systemd_watchdog, write_status
from .storage import Storage, StorageCapacityError

log = logging.getLogger("agentix")


class _BoundedFirewallResults:
    """Bounded completion mailbox that never silently loses actuator results."""
    def __init__(self, max_items: int) -> None:
        self.max_items = max(1, int(max_items))
        self._items: deque[tuple[_FirewallRequest, bool, str]] = deque()
        self._lock = threading.Lock()
        self._ready = threading.Condition(self._lock)
        self.overflow = 0

    def put(self, item: tuple[_FirewallRequest, bool, str], stop_event: threading.Event | None = None) -> bool:
        with self._ready:
            while len(self._items) >= self.max_items:
                if stop_event is not None and stop_event.is_set():
                    return False
                self._ready.wait(timeout=0.5)
            self._items.append(item)
            self._ready.notify_all()
            return True

    def get_nowait(self):
        with self._ready:
            if not self._items:
                raise IndexError
            item = self._items.popleft()
            self._ready.notify_all()
            return item


@dataclass(slots=True, frozen=True)
class _FirewallRequest:
    ip: str
    score: float
    reason: str
    expires_in: int
    submitted_at: float


class FirewallController:
    """Priority-aware, bounded, batched firewall actuator."""

    def __init__(self, firewall: NftFirewall, *, max_queue: int, max_batch_ips: int,
                 batch_interval: float, max_batches_per_minute: int, max_retry_seconds: int,
                 on_result=None) -> None:
        self.firewall = firewall
        self.max_queue = max_queue
        self.max_batch_ips = max_batch_ips
        self.batch_interval = batch_interval
        self.max_batches_per_minute = max_batches_per_minute
        self.max_retry_seconds = max_retry_seconds
        self.heap: list[tuple[float, int, _FirewallRequest]] = []
        self.pending_ips: set[str] = set()
        self.inflight_ips: set[str] = set()
        self.lock = threading.Lock()
        self.sequence = 0
        self.batch_times: deque[float] = deque()
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="agentix-firewall", daemon=True)
        self.shed = 0
        self.applied = 0
        self.errors = 0
        self.deferred = 0
        self.on_result = on_result
        self.shed_reasons: Counter[str] = Counter()
        self._last_shed_log = 0.0
        self._shed_log_interval = 30.0

    def _record_shed(self, reason: str, count: int = 1) -> None:
        self.shed_reasons[reason] += int(count)
        now = time.monotonic()
        if now - self._last_shed_log >= self._shed_log_interval:
            self._last_shed_log = now
            total = sum(self.shed_reasons.values())
            log.warning("FIREWALL_SHEDDING reason=%s total=%s queue=%s/%s", reason, total, len(self.heap), self.max_queue)

    def shedding_snapshot(self) -> dict[str, int]:
        with self.lock:
            snapshot = dict(self.shed_reasons)
            snapshot["queue"] = len(self.heap)
            snapshot["queue_max"] = self.max_queue
            snapshot["inflight"] = len(self.inflight_ips)
            snapshot["outstanding"] = len(self.heap) + len(self.inflight_ips)
            snapshot["applied"] = self.applied
            snapshot["errors"] = self.errors
            snapshot["deferred"] = self.deferred
            snapshot["total_shed"] = sum(self.shed_reasons.values())
            return snapshot

    def start(self) -> None:
        self.thread.start()

    def submit(self, req: _FirewallRequest) -> str:
        now = time.time()
        with self.lock:
            if req.ip in self.pending_ips or req.ip in self.inflight_ips:
                return "DUPLICATE"
            item = (-float(req.score), self.sequence, req)
            self.sequence += 1
            if len(self.heap) >= self.max_queue:
                lowest_index = max(range(len(self.heap)), key=lambda i: self.heap[i][0])
                lowest = self.heap[lowest_index]
                if req.score <= -lowest[0]:
                    self.shed += 1
                    self._record_shed("queue_full")
                    return "FULL"
                self.pending_ips.discard(lowest[2].ip)
                self.heap[lowest_index] = item
                heapq.heapify(self.heap)
            else:
                heapq.heappush(self.heap, item)
            self.pending_ips.add(req.ip)
            return "QUEUED"

    def _budget_ok(self, now: float) -> bool:
        with self.lock:
            while self.batch_times and now - self.batch_times[0] >= 60:
                self.batch_times.popleft()
            if len(self.batch_times) >= self.max_batches_per_minute:
                return False
            self.batch_times.append(now)
            return True

    def _take_batch(self) -> list[_FirewallRequest]:
        with self.lock:
            out: list[_FirewallRequest] = []
            while self.heap and len(out) < self.max_batch_ips:
                _, _, req = heapq.heappop(self.heap)
                self.pending_ips.discard(req.ip)
                self.inflight_ips.add(req.ip)
                out.append(req)
            return out

    def _requeue(self, batch: list[_FirewallRequest]) -> None:
        now = time.time()
        with self.lock:
            for req in batch:
                self.inflight_ips.discard(req.ip)
                if now - req.submitted_at >= self.max_retry_seconds:
                    self.shed += 1
                    self._record_shed("retry_expired")
                    continue
                if req.ip in self.pending_ips:
                    continue
                item = (-float(req.score), self.sequence, req)
                self.sequence += 1
                if len(self.heap) >= self.max_queue:
                    lowest_index = max(range(len(self.heap)), key=lambda i: self.heap[i][0])
                    lowest = self.heap[lowest_index]
                    if req.score <= -lowest[0]:
                        self.shed += 1
                        self._record_shed("retry_queue_full")
                        continue
                    self.pending_ips.discard(lowest[2].ip)
                    self.heap[lowest_index] = item
                    heapq.heapify(self.heap)
                else:
                    heapq.heappush(self.heap, item)
                self.pending_ips.add(req.ip)
                self.deferred += 1

    def _run(self) -> None:
        while not self.stop_event.wait(self.batch_interval):
            batch = self._take_batch()
            if not batch:
                continue
            now = time.time()
            if not self._budget_ok(now):
                self._requeue(batch)
                continue
            try:
                result = self.firewall.block_many(
                    [item.ip for item in batch],
                    max(i.expires_in for i in batch),
                )
                self.applied += result.succeeded
                successful_ips = set(result.successful_ips)
                if not successful_ips and result.succeeded == len(batch) and result.already_present == 0:
                    # Backward compatibility for simple test doubles implementing the
                    # pre-0.7.3 three-field result. The real nft actuator always
                    # returns explicit successful_ips.
                    successful_ips = {item.ip for item in batch}
                if self.on_result:
                    for item in batch:
                        if item.ip in successful_ips:
                            self.on_result(item, True, "")
                        else:
                            self.on_result(item, False, "not_applied")
                with self.lock:
                    for item in batch:
                        self.inflight_ips.discard(item.ip)
            except Exception as exc:
                self.errors += len(batch)
                self._requeue(batch)
                if self.on_result:
                    for item in batch:
                        self.on_result(item, False, type(exc).__name__)
                log.error("firewall batch failed count=%s error=%s", len(batch), type(exc).__name__)

    def queue_size(self) -> int:
        with self.lock:
            return len(self.heap)

    def outstanding_count(self) -> int:
        with self.lock:
            return len(self.heap) + len(self.inflight_ips)

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread.is_alive():
            self.thread.join(timeout=2)


class AgentixEngine:
    def __init__(self, cfg, storage: Storage, firewall: NftFirewall | None = None) -> None:
        self.cfg = cfg
        self.storage = storage
        self.buffer = RollingBuffer(cfg.rolling_buffer_max_events, cfg.rolling_buffer_seconds)
        self.patterns = PatternEngine(
            cfg.scan_paths_in_window, cfg.scan_window_seconds, cfg.subnet_distinct_ips,
            cfg.subnet_window_seconds, cfg.max_ip_states, storage._secret,
        )
        self.rep = ReputationEngine(
            cfg.observe_below, cfg.rate_limit_at, cfg.ban_at, cfg.honeypot_ban_at,
            cfg.decay_points_per_day, cfg.temporary_ban_seconds,
            cfg.allowlist_ips, cfg.allowlist_cidrs, cfg.refuse_reserved_addresses,
            cfg.decay_mode, cfg.half_life_seconds,
        )
        self._firewall_results = _BoundedFirewallResults(cfg.firewall_result_queue_max)
        actuator = firewall or NftFirewall()
        if cfg.enforcement_enabled and hasattr(actuator, "validate"):
            actuator.validate()
        self.firewall_controller = FirewallController(
            actuator,
            max_queue=cfg.firewall_queue_max,
            max_batch_ips=cfg.firewall_batch_max_ips,
            batch_interval=cfg.firewall_batch_interval,
            max_batches_per_minute=cfg.firewall_batches_per_minute,
            max_retry_seconds=cfg.firewall_max_retry_seconds,
            on_result=lambda req, ok, err: self._firewall_results.put(
                (req, ok, err), self.firewall_controller.stop_event
            ),
        )
        self.firewall_controller.start()
        self.events_processed = 0
        self.storage_shed = 0
        self.candidate_bans = 0
        self.bans = 0
        self.firewall_shed = 0
        self.load_high_events = 0
        self.processing_errors = 0
        self.stats_flush_shed = 0
        self.load_shedding_until = 0.0
        self.started_at = time.time()
        self._last_runtime_status = 0.0
        self._last_watchdog = 0.0
        self._watchdog_interval = max(1.0, int(os.environ.get("WATCHDOG_USEC", "0") or 0) / 1_000_000 / 2) if os.environ.get("WATCHDOG_USEC") else 0.0
        self._last_seen_ips: OrderedSeen = OrderedSeen(cfg.stats_ip_memory_max)
        self._stats_pending = {
            "unique_attackers": 0, "banned_ips": 0, "candidate_bans": 0,
            "events_processed": 0, "events_dropped": 0, "storage_shed": 0,
            "firewall_shed": 0, "load_high_events": 0,
        }
        self._stats_day = self._day(time.time())
        self._last_flush = time.time()
        if cfg.enforcement_enabled:
            self.restore_active_bans()
        self.write_runtime_status(state="running", force=True)

    @staticmethod
    def _day(ts: float) -> str:
        return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).date().isoformat()

    @property
    def pressure_mode(self) -> bool:
        # Observability state only. It never lowers detection thresholds.
        return time.time() < self.load_shedding_until

    def mark_load_shedding(self, seconds: int = 15) -> None:
        self.load_shedding_until = max(self.load_shedding_until, time.time() + seconds)

    def _stats_add(self, **values: int) -> None:
        for key, value in values.items():
            self._stats_pending[key] = self._stats_pending.get(key, 0) + int(value)
        self._flush_stats(False)

    def _flush_stats(self, force: bool) -> None:
        now = time.time()
        day = self._day(now)
        if day != self._stats_day:
            force = True
        if not force and now - self._last_flush < self.cfg.stats_flush_seconds and self._stats_pending["events_processed"] < self.cfg.stats_flush_events:
            return
        pending = dict(self._stats_pending)
        ghost_low = self.storage.ghost_low_signal_dropped
        ghost_rate = self.storage.ghost_rate_limited
        old_day = self._stats_day
        try:
            self.storage.update_daily(day=old_day, ghost_low_signal_dropped=ghost_low, ghost_rate_limited=ghost_rate, **pending)
        except StorageCapacityError:
            # Statistics must never crash the daemon or consume unbounded state.
            # Keep the small fixed pending map in memory and retry later.
            self.stats_flush_shed += 1
            self.mark_load_shedding(15)
            return
        self.storage.ghost_low_signal_dropped = 0
        self.storage.ghost_rate_limited = 0
        self._stats_pending = {key: 0 for key in pending}
        self._stats_day = day
        self._last_flush = now

    def write_runtime_status(self, receiver=None, *, state: str = "running", force: bool = False) -> None:
        now = time.time()
        interval = 5.0
        if not force and now - self._last_runtime_status < interval:
            return
        self._last_runtime_status = now
        status = {
            "schema_version": 1,
            "agentix_version": __import__("agentix").__version__,
            "enforcement_enabled": self.cfg.enforcement_enabled,
            "pid": os.getpid(),
            "state": state,
            "started_at": self.started_at,
            "updated_at": now,
            "events_processed": self.events_processed,
            "load_high_events": self.load_high_events,
            "processing_errors": self.processing_errors,
            "storage_shed": self.storage_shed,
            "stats_flush_shed": self.stats_flush_shed,
            "candidate_bans": self.candidate_bans,
            "bans": self.bans,
            "firewall_shed": self.firewall_shed,
            "pressure_mode": self.pressure_mode,
            "stats_flush_shed": self.stats_flush_shed,
            "storage": {**self.storage.capacity_status(), "wal_guard": self.storage.checkpoint_status()},
            "ghost_admission": self.storage.ghost_admission_status(),
            "firewall": self.firewall_controller.shedding_snapshot(),
        }
        if receiver is not None:
            status["ingress"] = receiver.stats_snapshot()
            status["queues"] = {
                "host_critical": receiver.host_critical.qsize(),
                "honey_critical": receiver.honey_critical.qsize(),
                "normal": receiver.normal.qsize(),
            }
            status["listeners_alive"] = receiver.listeners_alive
            status["listener_error"] = receiver.fatal_error
        try:
            write_status(self.cfg.runtime_status_path, status)
        except OSError as exc:
            log.error("RUNTIME_STATUS_ERROR error=%s", type(exc).__name__)

    def process(self, event: Event) -> None:
        event.validate()
        self.buffer.push(event)
        self.events_processed += 1

        if event.source == "system_load":
            # System pressure describes the host, not an attacker identity.
            # Never turn it into an actor, reputation score, or firewall action.
            self.load_high_events += 1
            self._stats_add(events_processed=1, load_high_events=1)
            return

        first_seen = self._last_seen_ips.add(event.ip)
        patterns = self.patterns.classify(event)
        if not patterns:
            self._stats_add(events_processed=1, unique_attackers=int(first_seen))
            return

        base_row = self.storage.get_actor(event.ip)
        base_score = 0.0
        if base_row is not None:
            base_score = self.rep.apply_decay(float(base_row["score"]), float(base_row["last_seen"]), event.ts)
        else:
            ghost = self.storage.get_ghost(event.ip)
            if ghost is not None:
                # Ghosts are continuity hints, not authoritative identity. This is
                # especially important for IPv6, where multiple addresses can share
                # the configured ghost prefix. Keep restored reputation deliberately
                # below the normal ban threshold so weak activity cannot inherit a
                # strong score solely from another address in the same prefix.
                base_score = min(self.cfg.ghost_restore_max_score, self.rep.apply_decay(float(ghost["score"]), float(ghost["last_seen"]), event.ts))

        try:
            row = self.storage.record_patterns(
                event.ip, event.ts, patterns, base_score=base_score, existing=base_row
            )
        except StorageCapacityError as exc:
            self.storage_shed += 1
            self._stats_add(events_processed=1, storage_shed=1, unique_attackers=int(first_seen))
            log.error("STORAGE_SHED reason=%s", str(exc)[:120])
            return
        assert row is not None

        strongest = max(patterns, key=lambda r: (r.score_delta, r.confidence))
        decision = self.rep.decide(
            ip=event.ip,
            score=float(row["score"]),
            last_seen=float(row["last_seen"]),
            pattern=strongest.name,
            now=event.ts,
        )

        if decision.action == "TEMP_BAN":
            if not self.cfg.enforcement_enabled:
                self._set_action(event.ip, "BAN_CANDIDATE")
                self.candidate_bans += 1
                self._stats_add(events_processed=1, unique_attackers=int(first_seen), candidate_bans=1)
                return
            active_or_reserved = self.storage.count_active_bans(event.ts) + self.firewall_controller.outstanding_count()
            if active_or_reserved >= self.cfg.max_active_bans:
                self._set_action(event.ip, "BAN_CAP_REACHED")
                self._stats_add(events_processed=1, unique_attackers=int(first_seen))
                return
            req = _FirewallRequest(event.ip, decision.score, decision.reason, self.cfg.temporary_ban_seconds, time.time())
            status = self.firewall_controller.submit(req)
            if status == "FULL":
                self.firewall_shed += 1
                self.mark_load_shedding()
                self._set_action(event.ip, "FIREWALL_QUEUE_FULL")
                self._stats_add(events_processed=1, unique_attackers=int(first_seen), firewall_shed=1)
            elif status == "QUEUED":
                self._set_action(event.ip, "BAN_QUEUED")
                self._stats_add(events_processed=1, unique_attackers=int(first_seen))
            else:
                self._stats_add(events_processed=1, unique_attackers=int(first_seen))
            return

        self._set_action(event.ip, decision.action)
        self._stats_add(events_processed=1, unique_attackers=int(first_seen))

    def _set_action(self, ip: str, action: str, ban_until: float = 0) -> bool:
        try:
            self.storage.set_action(ip, action, ban_until)
            return True
        except StorageCapacityError as exc:
            self.storage_shed += 1
            self.mark_load_shedding(15)
            log.error("STORAGE_SHED action=%s reason=%s", action, str(exc)[:120])
            return False

    def process_safely(self, event: Event) -> bool:
        try:
            self.process(event)
            return True
        except Exception as exc:
            self.processing_errors += 1
            log.error("PROCESSING_ERROR source=%s ip=%s error=%s", event.source, event.ip, type(exc).__name__)
            return False

    def process_flood_markers(self, markers: list[Event]) -> None:
        for marker in markers:
            self.process_safely(marker)

    def periodic_cleanup(self, receiver=None) -> None:
        now = time.time()
        self.patterns.cleanup(now)
        self.storage.maintenance(now)
        if self.storage.storage_pressure:
            self.mark_load_shedding(15)
        if receiver is not None:
            dropped = receiver.consume_queue_drops()
            if dropped:
                self._stats_add(events_dropped=dropped)
            if receiver.normal.qsize() > int(receiver.normal.max_queue * 0.75) or receiver.honey_critical.qsize() > int(receiver.honey_critical.max_queue * 0.75) or receiver.host_critical.qsize() > int(receiver.host_critical.max_queue * 0.75):
                self.mark_load_shedding()
        self._flush_stats(False)
        self.write_runtime_status(receiver)
        if self._watchdog_interval:
            now_mono = time.monotonic()
            if now_mono - self._last_watchdog >= self._watchdog_interval:
                self._last_watchdog = now_mono
                if systemd_watchdog():
                    systemd_status(f"events={self.events_processed} pressure={self.pressure_mode}")

    def drain_firewall_results(self) -> None:
        while True:
            try:
                req, ok, err = self._firewall_results.get_nowait()
            except IndexError:
                return
            if ok:
                if self._set_action(req.ip, "TEMP_BAN", time.time() + req.expires_in):
                    self.bans += 1
                self._stats_add(banned_ips=1)
            else:
                self._set_action(req.ip, "FIREWALL_ERROR")
                self.firewall_shed += 1
                self._stats_add(firewall_shed=1)

    def restore_active_bans(self) -> None:
        now = time.time()
        rows = self.storage.active_bans(now, self.cfg.max_active_bans)
        if not rows:
            return
        controller = self.firewall_controller
        for row in rows:
            ip = row["ip"]
            if not self.rep.safe_to_block(ip):
                self._set_action(ip, "RESTORE_SKIPPED")
                continue
            remaining = int(max(1, float(row["ban_until"]) - now))
            controller.submit(_FirewallRequest(ip, 100.0, "restore", min(remaining, self.cfg.temporary_ban_seconds), now))

    def shutdown(self) -> None:
        # Stop new actuator work first, then commit every completion that has
        # already crossed the firewall->DB boundary, and only then flush daily
        # statistics. Otherwise the final batch can update actions after the
        # last stats flush and disappear from the day-level report.
        self.firewall_controller.stop()
        while self.drain_firewall_results():
            pass
        self._flush_stats(True)
        self.write_runtime_status(state="stopped", force=True)


class OrderedSeen:
    def __init__(self, max_items: int) -> None:
        self.max_items = max(1, max_items)
        self._data: dict[str, None] = {}
        self._order: deque[str] = deque()

    def add(self, ip: str) -> bool:
        if ip in self._data:
            return False
        self._data[ip] = None
        self._order.append(ip)
        while len(self._order) > self.max_items:
            old = self._order.popleft()
            self._data.pop(old, None)
        return True
