from __future__ import annotations

import argparse
import ipaddress
import os
import time

from . import __version__
from .config import load_config
from .firewall import NftFirewall
from .patterns import PatternResult
from .reputation import ReputationEngine
from .report import write_report
from .runtime import read_status, runtime_state
from .storage import Storage


def _storage(cfg) -> Storage:
    return Storage(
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


def cmd_status(cfg) -> int:
    runtime = runtime_state(read_status(cfg.runtime_status_path))
    db = _storage(cfg)
    try:
        print(f"Agentix Lite Sentinel {__version__}")
        print(f"runtime: {runtime.get('state', 'unknown')}")
        if "pid" in runtime:
            print(f"runtime_pid: {runtime.get('pid')}")
            print(f"runtime_age_seconds: {runtime.get('age_seconds', 'n/a')}")
        print(f"enforcement: {'on' if cfg.enforcement_enabled else 'shadow'}")
        print(f"normal_socket: {'up' if cfg.socket_path.exists() else 'down'}")
        print(f"honey_critical_socket: {'up' if cfg.honey_critical_socket_path.exists() else 'down'}")
        print(f"host_critical_socket: {'up' if cfg.host_critical_socket_path.exists() else 'down'}")
        print(f"db: {db.db_size_bytes()} bytes")
        print(f"wal: {db.wal_size_bytes()} bytes")
        print(f"actors: {db._actor_count}/{cfg.max_persistent_actors}")
        print(f"ghosts: {db._ghost_count}/{cfg.max_ghosts}")
        active = db.count_active_bans(time.time())
        reserved = int(runtime.get("firewall", {}).get("outstanding", 0) or 0)
        print(f"active_or_reserved_bans: {active + reserved}/{cfg.max_active_bans} (active={active}, pending_or_inflight={reserved})")
        if runtime.get("state") in {"running", "stale", "stopped"}:
            print(f"events_processed: {runtime.get('events_processed', 0)}")
            print(f"processing_errors: {runtime.get('processing_errors', 0)}")
            print(f"load_high_events: {runtime.get('load_high_events', 0)}")
            print(f"storage_shed: {runtime.get('storage_shed', 0)}")
            print(f"firewall_shed: {runtime.get('firewall_shed', 0)}")
            print(f"listeners_alive: {runtime.get('listeners_alive', 'n/a')}")
            print(f"listener_error: {runtime.get('listener_error') or 'none'}")
            wal_guard = runtime.get("storage", {}).get("wal_guard", {})
            print(f"wal_guard_checks: {wal_guard.get('wal_guard_checks', 0)}")
            print(f"wal_guard_last_bytes: {wal_guard.get('wal_guard_last_bytes', 0)}")
            print(f"wal_guard_interval_writes: {wal_guard.get('wal_guard_interval_writes', cfg.wal_guard_interval_writes)}")
        else:
            print("daemon_runtime: unavailable")
        return 0
    finally:
        db.close()


def cmd_show(cfg, ip_text: str) -> int:
    ip = str(ipaddress.ip_address(ip_text))
    db = _storage(cfg)
    try:
        row = db.get_actor(ip)
        if row is None:
            ghost = db.get_ghost(ip)
            if ghost is None:
                print("not found")
                return 1
            print("actor: evicted")
            print(f"ghost_score: {ghost['score']}")
            print(f"ghost_attempts: {ghost['attempts']}")
            print(f"ghost_last_pattern: {ghost['last_pattern']}")
            return 0
        for key in row.keys():
            print(f"{key}: {row[key]}")
        return 0
    finally:
        db.close()


def _rep(cfg) -> ReputationEngine:
    return ReputationEngine(
        cfg.observe_below, cfg.rate_limit_at, cfg.ban_at, cfg.honeypot_ban_at,
        cfg.decay_points_per_day, cfg.temporary_ban_seconds,
        cfg.allowlist_ips, cfg.allowlist_cidrs, cfg.refuse_reserved_addresses,
        cfg.decay_mode, cfg.half_life_seconds,
    )


def cmd_ban(cfg, ip_text: str) -> int:
    ip = str(ipaddress.ip_address(ip_text))
    if not _rep(cfg).safe_to_block(ip):
        print("refused by safety policy")
        return 2
    db = _storage(cfg)
    try:
        if db.get_actor(ip) is None:
            db.record_patterns(ip, time.time(), [PatternResult("manual_ban", 0, 1.0)], base_score=0)
        NftFirewall().block(ip, cfg.temporary_ban_seconds)
        db.set_action(ip, "MANUAL_BAN", time.time() + cfg.temporary_ban_seconds)
        print(f"banned {ip} for {cfg.temporary_ban_seconds}s")
        return 0
    finally:
        db.close()


def cmd_unban(cfg, ip_text: str) -> int:
    ip = str(ipaddress.ip_address(ip_text))
    db = _storage(cfg)
    try:
        NftFirewall().unblock(ip)
        db.set_action(ip, "MANUAL_UNBAN", 0)
        print(f"unblocked {ip}")
        return 0
    finally:
        db.close()


def cmd_patterns(cfg) -> int:
    db = _storage(cfg)
    try:
        for row in db.top_patterns(20):
            print(f"{row['pattern']}\thits={row['hits']}")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentix", description="Agentix Lite Sentinel CLI")
    ap.add_argument("--config", default=os.environ.get("AGENTIX_CONFIG", "/opt/agentix/config.toml"))
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    show = sub.add_parser("show"); show.add_argument("ip")
    ban = sub.add_parser("ban"); ban.add_argument("ip")
    unban = sub.add_parser("unban"); unban.add_argument("ip")
    sub.add_parser("patterns")
    sub.add_parser("report")
    sub.add_parser("mcp")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    if args.command == "status": return cmd_status(cfg)
    if args.command == "show": return cmd_show(cfg, args.ip)
    if args.command == "ban": return cmd_ban(cfg, args.ip)
    if args.command == "unban": return cmd_unban(cfg, args.ip)
    if args.command == "patterns": return cmd_patterns(cfg)
    if args.command == "report": print(write_report(args.config)); return 0
    if args.command == "mcp":
        from mcp.server import serve_stdio
        return serve_stdio(args.config)
    return 2
