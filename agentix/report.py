from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import sys

from . import __release_date__, __version__
from .config import load_config
from .runtime import read_status, runtime_state
from .storage import Storage, StorageCapacityError


def write_report(config_path: str = "/opt/agentix/config.toml") -> Path:
    cfg = load_config(config_path)
    storage = Storage(
        cfg.db_path,
        fingerprint_key_path=cfg.fingerprint_key_path,
        max_persistent_actors=cfg.max_persistent_actors,
        max_ghosts=cfg.max_ghosts,
        max_db_bytes=cfg.max_db_bytes,
        wal_soft_limit_bytes=cfg.wal_soft_limit_bytes,
        wal_hard_limit_bytes=cfg.wal_hard_limit_bytes,
        checkpoint_interval_seconds=cfg.checkpoint_interval_seconds,
        size_check_interval_seconds=cfg.size_check_interval_seconds,
        checkpoint_max_backoff_seconds=cfg.checkpoint_max_backoff_seconds,
        checkpoint_pressure_retry_seconds=cfg.checkpoint_pressure_retry_seconds,
        wal_guard_interval_writes=cfg.wal_guard_interval_writes,
        ghost_ipv6_prefix_len=cfg.ghost_ipv6_prefix_len,
        ghost_min_score=cfg.ghost_min_score,
        ghost_min_attempts=cfg.ghost_min_attempts,
        ghost_admission_per_minute=cfg.ghost_admission_per_minute,
    )
    now = dt.datetime.now(dt.timezone.utc)
    day = now.date().isoformat()
    stats = storage.cx.execute("SELECT * FROM daily_stats WHERE day=?", (day,)).fetchone()
    stats_dict = dict(stats) if stats else {
        "unique_attackers": 0, "banned_ips": 0, "candidate_bans": 0,
        "events_processed": 0, "events_dropped": 0, "storage_shed": 0, "firewall_shed": 0,
        "ghost_low_signal_dropped": 0, "ghost_rate_limited": 0, "load_high_events": 0,
    }
    runtime = runtime_state(read_status(cfg.runtime_status_path))
    report = {
        "schema_version": 4,
        "agentix_version": __version__,
        "release_date": __release_date__,
        "day": day,
        "generated_at": now.isoformat(),
        "stats": stats_dict,
        "ghost_admission": {
            "runtime": runtime.get("ghost_admission", {}),
            "daily_low_signal_dropped": int(stats_dict.get("ghost_low_signal_dropped", 0)),
            "daily_rate_limited": int(stats_dict.get("ghost_rate_limited", 0)),
            "configured_admission_limit_per_minute": int(cfg.ghost_admission_per_minute),
        },
        "runtime": runtime,
        "shedding": {
            "active": bool(stats_dict.get("firewall_shed", 0) or stats_dict.get("storage_shed", 0) or stats_dict.get("events_dropped", 0)),
            "firewall_shed": int(stats_dict.get("firewall_shed", 0)),
            "storage_shed": int(stats_dict.get("storage_shed", 0)),
            "events_dropped": int(stats_dict.get("events_dropped", 0)),
            "interpretation": "firewall_shed means some ban requests were not applied; inspect the counts before treating enforcement as complete.",
        },
        "top_patterns": [dict(row) for row in storage.top_patterns(20)],
        "top_actors": [
            {"ip": row["ip"], "score": row["score"], "attempt_count": row["attempt_count"],
             "last_pattern": row["last_pattern"], "last_action": row["last_action"]}
            for row in storage.list_actor_rows(50)
        ],
        "capacity": storage.capacity_status(),
        "database": {
            "bytes_including_wal": storage.db_size_bytes(),
            "wal_bytes": storage.wal_size_bytes(),
            "actors": storage._actor_count,
            "ghosts": storage._ghost_count,
        },
    }
    cfg.report_dir.mkdir(parents=True, exist_ok=True)
    out = cfg.report_dir / f"{day}.json"
    out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    reports = sorted(cfg.report_dir.glob("*.json"))
    for path in reports[:-7]:
        path.unlink(missing_ok=True)
    try:
        storage.prune_old(90, 180)
    except StorageCapacityError:
        # Report generation must remain best-effort under storage pressure.
        pass
    storage.close()
    return out


if __name__ == "__main__":
    print(write_report(sys.argv[1] if len(sys.argv) > 1 else "/opt/agentix/config.toml"))
