from __future__ import annotations

from pathlib import Path
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
import threading
from typing import Iterable
import ipaddress
from collections import deque

from .patterns import PATTERN_BITS, PatternResult

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA wal_autocheckpoint=256;
PRAGMA cache_size=-4096;
PRAGMA temp_store=MEMORY;
PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS actors (
    ip TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    score REAL NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_pattern TEXT NOT NULL DEFAULT '',
    last_action TEXT NOT NULL DEFAULT '',
    pattern_mask INTEGER NOT NULL DEFAULT 0,
    ban_until REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_actors_last_seen ON actors(last_seen);
CREATE INDEX IF NOT EXISTS idx_actors_ban_until ON actors(ban_until);

CREATE TABLE IF NOT EXISTS ghosts (
    fingerprint TEXT PRIMARY KEY,
    last_seen REAL NOT NULL,
    score REAL NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    pattern_mask INTEGER NOT NULL DEFAULT 0,
    last_pattern TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ghosts_last_seen ON ghosts(last_seen);

CREATE TABLE IF NOT EXISTS pattern_counts (
    pattern TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS daily_stats (
    day TEXT PRIMARY KEY,
    unique_attackers INTEGER NOT NULL DEFAULT 0,
    banned_ips INTEGER NOT NULL DEFAULT 0,
    candidate_bans INTEGER NOT NULL DEFAULT 0,
    events_processed INTEGER NOT NULL DEFAULT 0,
    events_dropped INTEGER NOT NULL DEFAULT 0,
    storage_shed INTEGER NOT NULL DEFAULT 0,
    firewall_shed INTEGER NOT NULL DEFAULT 0,
    ghost_low_signal_dropped INTEGER NOT NULL DEFAULT 0,
    ghost_rate_limited INTEGER NOT NULL DEFAULT 0,
    load_high_events INTEGER NOT NULL DEFAULT 0
);
"""


class StorageCapacityError(RuntimeError):
    pass


class Storage:
    def __init__(
        self,
        path: str | Path,
        *,
        fingerprint_key_path: str | Path | None = None,
        max_persistent_actors: int = 100_000,
        max_ghosts: int = 100_000,
        max_db_bytes: int = 100 * 1024 * 1024,
        wal_soft_limit_bytes: int = 8 * 1024 * 1024,
        checkpoint_interval_seconds: int = 15,
        size_check_interval_seconds: int = 5,
        wal_hard_limit_bytes: int | None = None,
        checkpoint_max_backoff_seconds: int = 120,
        checkpoint_pressure_retry_seconds: int = 5,
        wal_guard_interval_writes: int = 32,
        ghost_ipv6_prefix_len: int = 64,
        ghost_min_score: float = 40.0,
        ghost_min_attempts: int = 2,
        ghost_admission_per_minute: int = 512,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_persistent_actors = max_persistent_actors
        self.max_ghosts = max_ghosts
        self.max_db_bytes = max_db_bytes
        self.wal_soft_limit_bytes = max(4096, min(wal_soft_limit_bytes, max_db_bytes // 2))
        self.wal_hard_limit_bytes = max(self.wal_soft_limit_bytes * 2, int(wal_hard_limit_bytes or min(max_db_bytes // 3, 32 * 1024 * 1024)))
        self.wal_hard_limit_bytes = min(self.wal_hard_limit_bytes, max_db_bytes - 4096)
        self.checkpoint_interval_seconds = max(1, checkpoint_interval_seconds)
        self.checkpoint_max_backoff_seconds = max(self.checkpoint_interval_seconds, int(checkpoint_max_backoff_seconds))
        self.checkpoint_pressure_retry_seconds = max(1, min(self.checkpoint_max_backoff_seconds, int(checkpoint_pressure_retry_seconds)))
        self.wal_guard_interval_writes = max(1, min(1024, int(wal_guard_interval_writes)))
        self._checkpoint_backoff = float(self.checkpoint_interval_seconds)
        self._next_checkpoint_at = 0.0
        self.checkpoint_attempts = 0
        self.checkpoint_busy = 0
        self.checkpoint_no_progress = 0
        self.checkpoint_completed_frames = 0
        self.checkpoint_last_log_frames = 0
        self.checkpoint_last_duration_ms = 0.0
        self.checkpoint_truncate_attempts = 0
        self.checkpoint_truncate_successes = 0
        self.ghost_ipv6_prefix_len = max(32, min(128, int(ghost_ipv6_prefix_len)))
        self.ghost_min_score = max(0.0, float(ghost_min_score))
        self.ghost_min_attempts = max(1, int(ghost_min_attempts))
        self.ghost_admission_per_minute = max(1, int(ghost_admission_per_minute))
        self._ghost_admissions: deque[float] = deque()
        self.ghost_low_signal_dropped = 0
        self.ghost_rate_limited = 0
        self.size_check_interval_seconds = max(1, size_check_interval_seconds)
        self._last_checkpoint = 0.0
        self._last_size_check = 0.0
        self._writes_since_size_check = 0
        self._writes_since_wal_guard = 0
        self._wal_guard_checks = 0
        self._wal_guard_last_frames = 0
        self._wal_guard_last_bytes = 0
        self._maintenance_stop = threading.Event()
        self._maintenance_wakeup = threading.Event()
        self._maintenance_thread: threading.Thread | None = None
        self._maintenance_lock = threading.Lock()
        self._maintenance_busy = False
        self._storage_pressure = False

        self.cx = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        self.cx.row_factory = sqlite3.Row
        self.cx.executescript(SCHEMA)
        # V5 disables SQLite's commit-thread autocheckpoint. A small PASSIVE
        # checkpoint worker handles it outside the event-processing thread.
        self.cx.execute("PRAGMA wal_autocheckpoint=0")
        self.cx.execute(f"PRAGMA journal_size_limit={int(self.wal_soft_limit_bytes)}")

        actor_cols = {row[1] for row in self.cx.execute("PRAGMA table_info(actors)")}
        if "pattern_mask" not in actor_cols:
            self.cx.execute("ALTER TABLE actors ADD COLUMN pattern_mask INTEGER NOT NULL DEFAULT 0")

        daily_cols = {row[1] for row in self.cx.execute("PRAGMA table_info(daily_stats)")}
        if "candidate_bans" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN candidate_bans INTEGER NOT NULL DEFAULT 0")
        if "storage_shed" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN storage_shed INTEGER NOT NULL DEFAULT 0")
        if "firewall_shed" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN firewall_shed INTEGER NOT NULL DEFAULT 0")
        if "ghost_low_signal_dropped" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN ghost_low_signal_dropped INTEGER NOT NULL DEFAULT 0")
        if "ghost_rate_limited" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN ghost_rate_limited INTEGER NOT NULL DEFAULT 0")
        if "load_high_events" not in daily_cols:
            self.cx.execute("ALTER TABLE daily_stats ADD COLUMN load_high_events INTEGER NOT NULL DEFAULT 0")

        self._actor_count = int(self.cx.execute("SELECT COUNT(*) FROM actors").fetchone()[0])
        self._ghost_count = int(self.cx.execute("SELECT COUNT(*) FROM ghosts").fetchone()[0])
        self._secret = self._load_or_create_key(fingerprint_key_path)

        page_size = int(self.cx.execute("PRAGMA page_size").fetchone()[0])
        self._page_size = max(512, page_size)
        max_pages = max(256, self.max_db_bytes // page_size)
        self.cx.execute(f"PRAGMA max_page_count={max_pages}")

    def _load_or_create_key(self, key_path: str | Path | None) -> bytes:
        path = Path(key_path) if key_path else self.path.with_suffix(self.path.suffix + ".key")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            key = path.read_bytes()
            if len(key) == 32:
                return key
            raise RuntimeError(f"invalid fingerprint key length: {path}")
        except FileNotFoundError:
            pass

        # Migrate the v0.3.x/v0.2.x embedded secret when present. This keeps
        # ghost fingerprints stable across the upgrade without keeping the key
        # inside the main SQLite database on new installs.
        try:
            row = self.cx.execute("SELECT value FROM meta WHERE key='fingerprint_secret'").fetchone()
            if row is not None and isinstance(row[0], (bytes, bytearray)) and len(row[0]) == 32:
                key = bytes(row[0])
                path.write_bytes(key)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                return key
        except sqlite3.DatabaseError:
            pass

        key = secrets.token_bytes(32)
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
                handle.flush()
                os.fsync(handle.fileno())
            tmp.replace(path)
        except Exception:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            raise
        return key

    def start_background_maintenance(self) -> None:
        if self._maintenance_thread and self._maintenance_thread.is_alive():
            return
        self._maintenance_stop.clear()
        self._maintenance_thread = threading.Thread(target=self._maintenance_loop, name="agentix-storage", daemon=True)
        self._maintenance_thread.start()

    def _maintenance_loop(self) -> None:
        cx = None
        try:
            cx = sqlite3.connect(self.path, timeout=0.1, isolation_level=None)
            cx.execute("PRAGMA journal_mode=WAL")
            cx.execute("PRAGMA synchronous=NORMAL")
            cx.execute("PRAGMA busy_timeout=100")
            cx.execute(f"PRAGMA journal_size_limit={int(self.wal_soft_limit_bytes)}")
            while not self._maintenance_stop.is_set():
                self._maintenance_wakeup.wait(self.checkpoint_interval_seconds)
                self._maintenance_wakeup.clear()
                if self._maintenance_stop.is_set():
                    break
                wal = self.wal_size_bytes()
                total = self.db_size_bytes()
                if wal >= self.wal_soft_limit_bytes // 2 or total >= int(self.max_db_bytes * 0.80):
                    if time.monotonic() < self._next_checkpoint_at:
                        self._storage_pressure = self.db_size_bytes() >= int(self.max_db_bytes * 0.90) or self.wal_size_bytes() >= self.wal_hard_limit_bytes
                        continue
                    with self._maintenance_lock:
                        self._maintenance_busy = True
                    try:
                        started = time.monotonic()
                        try:
                            row = cx.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                            duration_ms = (time.monotonic() - started) * 1000.0
                            self.checkpoint_attempts += 1
                            self.checkpoint_last_duration_ms = duration_ms
                            busy, log_frames, checkpointed = (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)
                            self.checkpoint_last_log_frames = log_frames
                            self.checkpoint_completed_frames += checkpointed
                            if busy or checkpointed < log_frames:
                                self.checkpoint_busy += int(bool(busy))
                                self.checkpoint_no_progress += int(checkpointed == 0 and log_frames > 0)
                                self._checkpoint_backoff = min(self.checkpoint_max_backoff_seconds, max(self.checkpoint_interval_seconds, self._checkpoint_backoff * 2.0))
                                # Once storage pressure is real, a 120s exponential
                                # backoff would unnecessarily prolong recovery after
                                # a reader finally releases its WAL snapshot. Keep the
                                # retry bounded to a small operational interval.
                                pressure = (self.db_size_bytes() >= int(self.max_db_bytes * 0.90)
                                            or self.wal_size_bytes() >= int(self.wal_hard_limit_bytes * 0.75))
                                if pressure:
                                    self._checkpoint_backoff = min(self._checkpoint_backoff, self.checkpoint_pressure_retry_seconds)
                            else:
                                # PASSIVE can recycle WAL frames without shrinking the physical file.
                                # Once all frames are checkpointed, a maintenance worker may safely
                                # attempt TRUNCATE so the hard disk-footprint guard reflects reality.
                                if self.wal_size_bytes() >= self.wal_soft_limit_bytes:
                                    self.checkpoint_truncate_attempts += 1
                                    try:
                                        trunc = cx.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                                        if trunc and int(trunc[0]) == 0:
                                            self.checkpoint_truncate_successes += 1
                                    except sqlite3.OperationalError:
                                        pass
                                self._checkpoint_backoff = float(self.checkpoint_interval_seconds)
                                self._last_checkpoint = time.time()
                            self._next_checkpoint_at = time.monotonic() + self._checkpoint_backoff
                        except sqlite3.OperationalError:
                            self.checkpoint_attempts += 1
                            self.checkpoint_busy += 1
                            self._checkpoint_backoff = min(self.checkpoint_max_backoff_seconds, max(self.checkpoint_interval_seconds, self._checkpoint_backoff * 2.0))
                            pressure = (self.db_size_bytes() >= int(self.max_db_bytes * 0.90)
                                        or self.wal_size_bytes() >= int(self.wal_hard_limit_bytes * 0.75))
                            if pressure:
                                self._checkpoint_backoff = min(self._checkpoint_backoff, self.checkpoint_pressure_retry_seconds)
                            self._next_checkpoint_at = time.monotonic() + self._checkpoint_backoff
                    finally:
                        with self._maintenance_lock:
                            self._maintenance_busy = False
                self._storage_pressure = self.db_size_bytes() >= int(self.max_db_bytes * 0.90) or self.wal_size_bytes() >= self.wal_hard_limit_bytes
        except sqlite3.Error:
            self._storage_pressure = True
        finally:
            if cx is not None:
                try:
                    cx.close()
                except sqlite3.Error:
                    pass

    @property
    def storage_pressure(self) -> bool:
        return self._storage_pressure

    def maintenance_thread_alive(self) -> bool:
        return bool(self._maintenance_thread and self._maintenance_thread.is_alive())

    @property
    def maintenance_busy(self) -> bool:
        with self._maintenance_lock:
            return self._maintenance_busy

    def request_maintenance(self) -> None:
        self._maintenance_wakeup.set()

    def close(self) -> None:
        self._maintenance_stop.set()
        self._maintenance_wakeup.set()
        if self._maintenance_thread and self._maintenance_thread.is_alive():
            self._maintenance_thread.join(timeout=2)
        try:
            self.checkpoint_wal(truncate=True)
        except sqlite3.Error:
            pass
        self.cx.close()

    def checkpoint_wal(self, *, truncate: bool = False) -> None:
        mode = "TRUNCATE" if truncate else "PASSIVE"
        self.cx.execute(f"PRAGMA wal_checkpoint({mode})")
        self._last_checkpoint = time.time()

    def db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += Path(f"{self.path}{suffix}").stat().st_size
            except FileNotFoundError:
                pass
        return total

    def wal_size_bytes(self) -> int:
        try:
            return Path(f"{self.path}-wal").stat().st_size
        except FileNotFoundError:
            return 0

    def _wal_guard(self, *, force: bool = False) -> None:
        """Cheap pre-write WAL guard using SQLite's own WAL frame accounting.

        The old guard relied mainly on periodic filesystem stat() calls. Under a
        very fast writer that leaves a window where many transactions can land
        before the next size check. NOOP does not checkpoint, but asks SQLite for
        the current WAL frame count, so it gives us a cheap hot-path ceiling.
        Physical size checks remain the slower second layer in maintenance().
        """
        if not force and self._writes_since_wal_guard < self.wal_guard_interval_writes:
            return
        row = self.cx.execute("PRAGMA wal_checkpoint(NOOP)").fetchone()
        log_frames = int(row[1]) if row and len(row) >= 2 and int(row[1]) >= 0 else 0
        wal_bytes = log_frames * self._page_size
        self._wal_guard_checks += 1
        self._wal_guard_last_frames = log_frames
        self._wal_guard_last_bytes = wal_bytes
        self._writes_since_wal_guard = 0
        if wal_bytes >= self.wal_hard_limit_bytes:
            self._storage_pressure = True
            raise StorageCapacityError("WAL hard limit reached")

    def _prepare_write(self) -> None:
        """Guard every data-write path before it touches SQLite."""
        if self._storage_pressure:
            raise StorageCapacityError("persistent storage shedding active")
        self._wal_guard()
        if self._writes_since_size_check < 32:
            return
        self._writes_since_size_check = 0
        total_now = self.db_size_bytes()
        wal_now = self.wal_size_bytes()
        self._last_size_check = time.time()
        self._storage_pressure = total_now >= int(self.max_db_bytes * 0.90) or wal_now >= self.wal_hard_limit_bytes
        if self._storage_pressure:
            raise StorageCapacityError("persistent storage shedding active")
        if wal_now >= self.wal_soft_limit_bytes // 2:
            if self._maintenance_thread and self._maintenance_thread.is_alive():
                self.request_maintenance()
            else:
                self.checkpoint_wal(truncate=False)
                total_after = self.db_size_bytes()
                wal_after = self.wal_size_bytes()
                self._storage_pressure = total_after >= int(self.max_db_bytes * 0.90) or wal_after >= self.wal_hard_limit_bytes
                if self._storage_pressure:
                    raise StorageCapacityError("persistent storage shedding active")

    def _record_write(self) -> None:
        self._writes_since_size_check += 1
        self._writes_since_wal_guard += 1

    def maintenance(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if now - self._last_size_check >= self.size_check_interval_seconds:
            self._last_size_check = now
            total = self.db_size_bytes()
            wal = self.wal_size_bytes()
            self._storage_pressure = total >= int(self.max_db_bytes * 0.90) or wal >= self.wal_hard_limit_bytes
            if self._maintenance_thread and self._maintenance_thread.is_alive():
                if wal >= self.wal_soft_limit_bytes // 2 or total >= int(self.max_db_bytes * 0.80):
                    self.request_maintenance()
            elif wal >= self.wal_soft_limit_bytes // 2:
                # Tests/manual mode: retain deterministic behaviour when no worker is running.
                self.checkpoint_wal(truncate=False)
                total_after = self.db_size_bytes()
                wal_after = self.wal_size_bytes()
                self._storage_pressure = total_after >= int(self.max_db_bytes * 0.90) or wal_after >= self.wal_hard_limit_bytes

    def _ghost_identity(self, ip: str) -> str:
        obj = ipaddress.ip_address(ip)
        if obj.version == 6:
            network = ipaddress.ip_network(f"{obj}/{self.ghost_ipv6_prefix_len}", strict=False)
            return f"v6/{network.network_address}/{self.ghost_ipv6_prefix_len}"
        return f"v4/{obj}"

    def _legacy_fingerprint(self, ip: str) -> str:
        return hmac.new(self._secret, ip.encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def checkpoint_status(self) -> dict[str, int | float]:
        return {
            "attempts": self.checkpoint_attempts,
            "busy": self.checkpoint_busy,
            "no_progress": self.checkpoint_no_progress,
            "completed_frames": self.checkpoint_completed_frames,
            "last_log_frames": self.checkpoint_last_log_frames,
            "last_duration_ms": round(self.checkpoint_last_duration_ms, 3),
            "backoff_seconds": round(self._checkpoint_backoff, 3),
            "truncate_attempts": self.checkpoint_truncate_attempts,
            "truncate_successes": self.checkpoint_truncate_successes,
            "wal_guard_checks": self._wal_guard_checks,
            "wal_guard_last_frames": self._wal_guard_last_frames,
            "wal_guard_last_bytes": self._wal_guard_last_bytes,
            "wal_guard_interval_writes": self.wal_guard_interval_writes,
        }

    def capacity_status(self) -> dict[str, int | float | bool]:
        return {
            "db_bytes": self.db_size_bytes(),
            "wal_bytes": self.wal_size_bytes(),
            "storage_pressure": bool(self.storage_pressure),
            "ghosts": self._ghost_count,
            "actors": self._actor_count,
            "checkpoint_attempts": self.checkpoint_attempts,
            "checkpoint_busy": self.checkpoint_busy,
            "checkpoint_no_progress": self.checkpoint_no_progress,
            "checkpoint_completed_frames": self.checkpoint_completed_frames,
            "checkpoint_last_log_frames": self.checkpoint_last_log_frames,
            "checkpoint_last_duration_ms": round(self.checkpoint_last_duration_ms, 3),
            "checkpoint_backoff_seconds": round(self._checkpoint_backoff, 3),
            "checkpoint_truncate_attempts": self.checkpoint_truncate_attempts,
            "checkpoint_truncate_successes": self.checkpoint_truncate_successes,
        }

    def fingerprint(self, ip: str) -> str:
        identity = self._ghost_identity(ip)
        return hmac.new(self._secret, identity.encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def get_actor(self, ip: str):
        return self.cx.execute("SELECT * FROM actors WHERE ip=?", (ip,)).fetchone()

    def get_ghost(self, ip: str):
        row = self.cx.execute("SELECT * FROM ghosts WHERE fingerprint=?", (self.fingerprint(ip),)).fetchone()
        if row is not None:
            return row
        # V6 keeps existing IPv4/IPv6 legacy ghosts readable during upgrade.
        return self.cx.execute("SELECT * FROM ghosts WHERE fingerprint=?", (self._legacy_fingerprint(ip),)).fetchone()

    def _ghost_admit(self, row: sqlite3.Row) -> bool:
        existing = self.cx.execute("SELECT 1 FROM ghosts WHERE fingerprint=?", (self.fingerprint(row["ip"]),)).fetchone()
        if existing is not None:
            return True
        if float(row["score"]) < self.ghost_min_score and int(row["attempt_count"]) < self.ghost_min_attempts:
            self.ghost_low_signal_dropped += 1
            return False
        now = time.monotonic()
        while self._ghost_admissions and now - self._ghost_admissions[0] >= 60.0:
            self._ghost_admissions.popleft()
        if len(self._ghost_admissions) >= self.ghost_admission_per_minute:
            self.ghost_rate_limited += 1
            return False
        self._ghost_admissions.append(now)
        return True

    def _remember_ghost(self, row: sqlite3.Row) -> bool:
        if not self._ghost_admit(row):
            return False
        fp = self.fingerprint(row["ip"])
        self.cx.execute(
            """INSERT INTO ghosts(fingerprint,last_seen,score,attempts,pattern_mask,last_pattern)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO UPDATE SET
                   last_seen=MAX(ghosts.last_seen, excluded.last_seen),
                   score=MAX(ghosts.score, excluded.score),
                   attempts=ghosts.attempts+excluded.attempts,
                   pattern_mask=(ghosts.pattern_mask | excluded.pattern_mask),
                   last_pattern=excluded.last_pattern""",
            (fp, row["last_seen"], row["score"], row["attempt_count"], row["pattern_mask"], row["last_pattern"]),
        )
        if self.cx.execute("SELECT changes()").fetchone()[0]:
            # Recalculate only on the rare eviction path. This is intentionally not hot path work.
            self._ghost_count = int(self.cx.execute("SELECT COUNT(*) FROM ghosts").fetchone()[0])
        return True

    def _trim_ghosts(self) -> None:
        overflow = self._ghost_count - self.max_ghosts
        if overflow <= 0:
            return
        self.cx.execute(
            "DELETE FROM ghosts WHERE fingerprint IN (SELECT fingerprint FROM ghosts ORDER BY last_seen ASC LIMIT ?)",
            (overflow,),
        )
        self._ghost_count = int(self.cx.execute("SELECT COUNT(*) FROM ghosts").fetchone()[0])

    def _evict_for_capacity(self, now: float, needed: int = 1) -> None:
        if self._actor_count + needed > self.max_persistent_actors:
            to_free = self._actor_count + needed - self.max_persistent_actors
            limit = max(to_free, min(512, max(1, self.max_persistent_actors // 50)))
            rows = self.cx.execute(
                "SELECT * FROM actors WHERE ban_until<=? ORDER BY last_seen ASC LIMIT ?",
                (now, limit),
            ).fetchall()
            if not rows:
                raise StorageCapacityError("persistent actor capacity reached")
            self.cx.execute("BEGIN")
            try:
                for row in rows:
                    self._remember_ghost(row)
                    self.cx.execute("DELETE FROM actors WHERE ip=?", (row["ip"],))
                self.cx.execute("COMMIT")
            except Exception:
                self.cx.execute("ROLLBACK")
                raise
            self._actor_count -= len(rows)
            self._trim_ghosts()

        now_check = time.time()
        if self.wal_size_bytes() >= self.wal_hard_limit_bytes:
            self._storage_pressure = True
            if not (self._maintenance_thread and self._maintenance_thread.is_alive()):
                self.checkpoint_wal(truncate=True)
            if self.wal_size_bytes() >= self.wal_hard_limit_bytes:
                raise StorageCapacityError("WAL hard limit reached")
        if self.db_size_bytes() >= self.max_db_bytes:
            self._storage_pressure = True
            raise StorageCapacityError("persistent database capacity reached")
        if now_check - self._last_size_check >= self.size_check_interval_seconds:
            self._last_size_check = now_check
            self.maintenance(now_check)
            if self.db_size_bytes() >= self.max_db_bytes:
                self.checkpoint_wal(truncate=False)
                if self.db_size_bytes() >= self.max_db_bytes:
                    raise StorageCapacityError("persistent database capacity reached")

        if self._actor_count + needed > self.max_persistent_actors:
            raise StorageCapacityError("persistent actor capacity reached")

    @staticmethod
    def _mask(results: Iterable[PatternResult]) -> int:
        mask = 0
        for result in results:
            mask |= PATTERN_BITS.get(result.name, 0)
        return mask

    def record_patterns(
        self,
        ip: str,
        now: float,
        patterns: Iterable[PatternResult],
        *,
        base_score: float,
        existing: sqlite3.Row | None = None,
    ) -> sqlite3.Row | None:
        results = list(patterns)
        if not results:
            return self.get_actor(ip)

        self._prepare_write()

        if existing is None:
            existing = self.get_actor(ip)
        if existing is None:
            ghost = self.get_ghost(ip)
            if ghost is not None:
                self.cx.execute("DELETE FROM ghosts WHERE fingerprint=?", (ghost["fingerprint"],))
                self._ghost_count = max(0, self._ghost_count - 1)
            self._evict_for_capacity(now, 1)

        score = max(0.0, min(100.0, float(base_score) + sum(float(r.score_delta) for r in results)))
        strongest = max(results, key=lambda result: (result.score_delta, result.confidence))
        mask = self._mask(results)

        self.cx.execute("BEGIN")
        try:
            if existing is None:
                self.cx.execute(
                    "INSERT INTO actors(ip,first_seen,last_seen,score,attempt_count,last_pattern,pattern_mask) VALUES(?,?,?,?,?,?,?)",
                    (ip, now, now, score, 1, strongest.name, mask),
                )
                self._actor_count += 1
            else:
                self.cx.execute(
                    "UPDATE actors SET last_seen=?,score=?,attempt_count=attempt_count+1,last_pattern=?,pattern_mask=(pattern_mask | ?) WHERE ip=?",
                    (now, score, strongest.name, mask, ip),
                )
            for result in results:
                self.cx.execute(
                    "INSERT INTO pattern_counts(pattern,first_seen,last_seen,hits) VALUES(?,?,?,1) ON CONFLICT(pattern) DO UPDATE SET last_seen=excluded.last_seen,hits=hits+1",
                    (result.name, now, now),
                )
            self.cx.execute("COMMIT")
        except sqlite3.DatabaseError as exc:
            self.cx.execute("ROLLBACK")
            if "full" in str(exc).lower() or "maximum" in str(exc).lower() or "disk" in str(exc).lower():
                raise StorageCapacityError("persistent database capacity reached") from exc
            raise

        self._record_write()
        return self.get_actor(ip)

    def set_action(self, ip: str, action: str, ban_until: float = 0) -> None:
        self._prepare_write()
        try:
            cursor = self.cx.execute("UPDATE actors SET last_action=?,ban_until=? WHERE ip=?", (action, ban_until, ip))
        except sqlite3.DatabaseError as exc:
            message = str(exc).lower()
            if "full" in message or "maximum" in message or "disk" in message:
                self._storage_pressure = True
                raise StorageCapacityError("persistent database capacity reached") from exc
            raise
        if cursor.rowcount:
            self._record_write()

    def count_active_bans(self, now: float) -> int:
        return int(self.cx.execute("SELECT COUNT(*) FROM actors WHERE ban_until>?", (now,)).fetchone()[0])

    def active_bans(self, now: float, limit: int = 1000):
        return self.cx.execute(
            "SELECT ip,ban_until FROM actors WHERE ban_until>? ORDER BY ban_until DESC LIMIT ?",
            (now, int(limit)),
        ).fetchall()

    def list_actor_rows(self, limit: int = 1000):
        return self.cx.execute(
            "SELECT * FROM actors ORDER BY score DESC,last_seen DESC LIMIT ?",
            (max(1, min(int(limit), 10000)),),
        ).fetchall()

    def top_patterns(self, limit: int = 20):
        return self.cx.execute(
            "SELECT pattern,hits,last_seen FROM pattern_counts ORDER BY hits DESC LIMIT ?",
            (max(1, min(int(limit), 100)),),
        ).fetchall()

    def update_daily(
        self,
        *,
        day: str,
        unique_attackers: int = 0,
        banned_ips: int = 0,
        candidate_bans: int = 0,
        events_processed: int = 0,
        events_dropped: int = 0,
        storage_shed: int = 0,
        firewall_shed: int = 0,
        ghost_low_signal_dropped: int = 0,
        ghost_rate_limited: int = 0,
        load_high_events: int = 0,
    ) -> None:
        self._prepare_write()
        try:
            self.cx.execute(
                """INSERT INTO daily_stats(day,unique_attackers,banned_ips,candidate_bans,events_processed,events_dropped,storage_shed,firewall_shed,ghost_low_signal_dropped,ghost_rate_limited,load_high_events)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(day) DO UPDATE SET
                       unique_attackers=unique_attackers+excluded.unique_attackers,
                       banned_ips=banned_ips+excluded.banned_ips,
                       candidate_bans=candidate_bans+excluded.candidate_bans,
                       events_processed=events_processed+excluded.events_processed,
                       events_dropped=events_dropped+excluded.events_dropped,
                       storage_shed=storage_shed+excluded.storage_shed,
                       firewall_shed=firewall_shed+excluded.firewall_shed,
                       ghost_low_signal_dropped=ghost_low_signal_dropped+excluded.ghost_low_signal_dropped,
                       ghost_rate_limited=ghost_rate_limited+excluded.ghost_rate_limited,
                       load_high_events=load_high_events+excluded.load_high_events""",
                (day, unique_attackers, banned_ips, candidate_bans, events_processed, events_dropped, storage_shed, firewall_shed, ghost_low_signal_dropped, ghost_rate_limited, load_high_events),
            )
        except sqlite3.DatabaseError as exc:
            message = str(exc).lower()
            if "full" in message or "maximum" in message or "disk" in message:
                self._storage_pressure = True
                raise StorageCapacityError("persistent database capacity reached") from exc
            raise
        self._record_write()

    def ghost_admission_status(self) -> dict[str, int]:
        return {
            "low_signal_dropped": int(self.ghost_low_signal_dropped),
            "rate_limited": int(self.ghost_rate_limited),
            "admission_window": len(self._ghost_admissions),
            "admission_limit_per_minute": int(self.ghost_admission_per_minute),
        }

    def recent_daily_stats(self, days: int = 7):
        return self.cx.execute(
            "SELECT * FROM daily_stats ORDER BY day DESC LIMIT ?",
            (max(1, min(int(days), 365)),),
        ).fetchall()

    def prune_old(self, actor_days: int = 90, ghost_days: int = 180) -> None:
        self._prepare_write()
        now = time.time()
        cutoff = now - actor_days * 86400
        rows = self.cx.execute(
            "SELECT * FROM actors WHERE last_seen<? AND ban_until<? ORDER BY last_seen ASC LIMIT 500",
            (cutoff, now),
        ).fetchall()
        if rows:
            self.cx.execute("BEGIN")
            try:
                for row in rows:
                    self._remember_ghost(row)
                placeholders = ",".join("?" for _ in rows)
                self.cx.execute(
                    f"DELETE FROM actors WHERE ip IN ({placeholders})",
                    tuple(row["ip"] for row in rows),
                )
                self.cx.execute("COMMIT")
            except Exception:
                self.cx.execute("ROLLBACK")
                raise
        self._actor_count = int(self.cx.execute("SELECT COUNT(*) FROM actors").fetchone()[0])
        self.cx.execute("DELETE FROM ghosts WHERE last_seen<?", (now - ghost_days * 86400,))
        self._ghost_count = int(self.cx.execute("SELECT COUNT(*) FROM ghosts").fetchone()[0])
        self.cx.execute("DELETE FROM pattern_counts WHERE last_seen<?", (cutoff,))
        self.cx.execute("DELETE FROM daily_stats WHERE day<date('now',?)", (f"-{max(actor_days, 7)} days",))
        self._trim_ghosts()
        try:
            self.cx.execute("PRAGMA incremental_vacuum(500)")
        except sqlite3.DatabaseError:
            pass
        self._record_write()
        self.checkpoint_wal(truncate=True)
