from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class Config:
    socket_path: Path
    honey_critical_socket_path: Path
    host_critical_socket_path: Path
    db_path: Path
    fingerprint_key_path: Path
    report_dir: Path
    rolling_buffer_seconds: int
    rolling_buffer_max_events: int
    max_ip_states: int
    max_persistent_actors: int
    max_ghosts: int
    max_db_bytes: int
    wal_soft_limit_bytes: int
    checkpoint_interval_seconds: int
    size_check_interval_seconds: int
    observe_below: float
    rate_limit_at: float
    ban_at: float
    honeypot_ban_at: float
    temporary_ban_seconds: int
    max_active_bans: int
    enforcement_enabled: bool
    decay_points_per_day: float
    ssh_enabled: bool
    load_enabled: bool
    load_sample_seconds: int
    allowlist_ips: tuple[str, ...]
    allowlist_cidrs: tuple[str, ...]
    refuse_reserved_addresses: bool
    ssh_failures_per_minute: int
    ssh_state_max_ips: int
    ssh_emit_cooldown_seconds: int
    scan_paths_in_window: int
    scan_window_seconds: int
    subnet_distinct_ips: int
    subnet_window_seconds: int
    honeypot_port: int
    honeypot_cooldown_seconds: int
    honeypot_max_ips: int
    normal_queue_max_events: int
    honey_critical_queue_max_events: int
    host_critical_queue_max_events: int
    normal_per_ip_rate: int
    honey_critical_per_ip_rate: int
    host_critical_per_ip_rate: int
    per_ip_queued_cap: int
    socket_receive_buffer_bytes: int
    firewall_queue_max: int
    firewall_batch_max_ips: int
    firewall_batch_interval: float
    firewall_batches_per_minute: int
    firewall_max_retry_seconds: int
    stats_flush_seconds: int
    stats_flush_events: int
    stats_ip_memory_max: int
    wal_hard_limit_bytes: int = 33554432
    checkpoint_max_backoff_seconds: int = 120
    checkpoint_pressure_retry_seconds: int = 5
    ghost_ipv6_prefix_len: int = 64
    ghost_min_score: float = 40.0
    ghost_min_attempts: int = 2
    ghost_admission_per_minute: int = 512
    ghost_restore_max_score: float = 20.0
    firewall_result_queue_max: int = 1024
    wal_guard_interval_writes: int = 32
    decay_mode: str = "linear"
    half_life_seconds: float = 86400.0
    runtime_status_path: Path = Path("/run/agentix/status.json")
    honey_sender_uid: int = 65534


def _pos(value: object, name: str) -> int:
    result = int(value)
    if result < 1:
        raise ValueError(f"{name} must be >= 1")
    return result


def load_config(path: str | Path) -> Config:
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    agent = raw["agent"]
    rep = raw["reputation"]
    sensors = raw["sensors"]
    safety = raw["safety"]
    thresholds = raw["thresholds"]
    honeypot = raw["honeypot"]
    transport = raw["transport"]
    firewall = raw["firewall"]
    storage = raw["storage"]
    allow_ips = tuple(safety.get("allowlist_ips", []))
    allow_cidrs = tuple(safety.get("allowlist_cidrs", []))
    for value in allow_ips:
        ipaddress.ip_address(value)
    for value in allow_cidrs:
        ipaddress.ip_network(value, strict=False)

    cfg = Config(
        socket_path=Path(agent["socket_path"]),
        honey_critical_socket_path=Path(agent["honey_critical_socket_path"]),
        host_critical_socket_path=Path(agent["host_critical_socket_path"]),
        db_path=Path(agent["db_path"]),
        fingerprint_key_path=Path(agent["fingerprint_key_path"]),
        report_dir=Path(agent["report_dir"]),
        rolling_buffer_seconds=_pos(agent["rolling_buffer_seconds"], "rolling_buffer_seconds"),
        rolling_buffer_max_events=_pos(agent["rolling_buffer_max_events"], "rolling_buffer_max_events"),
        max_ip_states=_pos(agent["max_ip_states"], "max_ip_states"),
        max_persistent_actors=_pos(agent["max_persistent_actors"], "max_persistent_actors"),
        max_ghosts=_pos(agent["max_ghosts"], "max_ghosts"),
        max_db_bytes=_pos(agent["max_db_bytes"], "max_db_bytes"),
        wal_soft_limit_bytes=_pos(storage["wal_soft_limit_bytes"], "wal_soft_limit_bytes"),
        wal_hard_limit_bytes=_pos(storage.get("wal_hard_limit_bytes", min(int(agent["max_db_bytes"]) // 3, 32 * 1024 * 1024)), "wal_hard_limit_bytes"),
        checkpoint_max_backoff_seconds=_pos(storage.get("checkpoint_max_backoff_seconds", 120), "checkpoint_max_backoff_seconds"),
        checkpoint_pressure_retry_seconds=_pos(storage.get("checkpoint_pressure_retry_seconds", 5), "checkpoint_pressure_retry_seconds"),
        wal_guard_interval_writes=_pos(storage.get("wal_guard_interval_writes", 32), "wal_guard_interval_writes"),
        ghost_ipv6_prefix_len=_pos(storage.get("ghost_ipv6_prefix_len", 64), "ghost_ipv6_prefix_len"),
        ghost_min_score=float(storage.get("ghost_min_score", 40.0)),
        ghost_min_attempts=_pos(storage.get("ghost_min_attempts", 2), "ghost_min_attempts"),
        ghost_admission_per_minute=_pos(storage.get("ghost_admission_per_minute", 512), "ghost_admission_per_minute"),
        ghost_restore_max_score=float(storage.get("ghost_restore_max_score", 20.0)),
        checkpoint_interval_seconds=_pos(storage["checkpoint_interval_seconds"], "checkpoint_interval_seconds"),
        size_check_interval_seconds=_pos(storage["size_check_interval_seconds"], "size_check_interval_seconds"),
        observe_below=float(rep["observe_below"]),
        rate_limit_at=float(rep["rate_limit_at"]),
        ban_at=float(rep["ban_at"]),
        honeypot_ban_at=float(rep["honeypot_ban_at"]),
        temporary_ban_seconds=_pos(rep["temporary_ban_seconds"], "temporary_ban_seconds"),
        max_active_bans=_pos(rep["max_active_bans"], "max_active_bans"),
        enforcement_enabled=bool(rep.get("enforcement_enabled", False)),
        decay_points_per_day=float(rep["decay_points_per_day"]),
        decay_mode=str(rep.get("decay_mode", "linear")),
        half_life_seconds=float(rep.get("half_life_seconds", 86400.0)),
        runtime_status_path=Path(agent.get("runtime_status_path", "/run/agentix/status.json")),
        honey_sender_uid=_pos(transport.get("honey_sender_uid", 65534), "honey_sender_uid"),
        ssh_enabled=bool(sensors["ssh_enabled"]),
        load_enabled=bool(sensors["load_enabled"]),
        load_sample_seconds=_pos(sensors["load_sample_seconds"], "load_sample_seconds"),
        allowlist_ips=allow_ips,
        allowlist_cidrs=allow_cidrs,
        refuse_reserved_addresses=bool(safety["refuse_reserved_addresses"]),
        ssh_failures_per_minute=_pos(thresholds["ssh_failures_per_minute"], "ssh_failures_per_minute"),
        ssh_state_max_ips=_pos(thresholds["ssh_state_max_ips"], "ssh_state_max_ips"),
        ssh_emit_cooldown_seconds=_pos(thresholds["ssh_emit_cooldown_seconds"], "ssh_emit_cooldown_seconds"),
        scan_paths_in_window=_pos(thresholds["scan_paths_in_window"], "scan_paths_in_window"),
        scan_window_seconds=_pos(thresholds["scan_window_seconds"], "scan_window_seconds"),
        subnet_distinct_ips=_pos(thresholds["subnet_distinct_ips"], "subnet_distinct_ips"),
        subnet_window_seconds=_pos(thresholds["subnet_window_seconds"], "subnet_window_seconds"),
        honeypot_port=_pos(honeypot["port"], "honeypot.port"),
        honeypot_cooldown_seconds=_pos(honeypot["cooldown_seconds"], "honeypot.cooldown_seconds"),
        honeypot_max_ips=_pos(honeypot["max_ips"], "honeypot.max_ips"),
        normal_queue_max_events=_pos(transport["normal_queue_max_events"], "normal_queue_max_events"),
        honey_critical_queue_max_events=_pos(transport["honey_critical_queue_max_events"], "honey_critical_queue_max_events"),
        host_critical_queue_max_events=_pos(transport["host_critical_queue_max_events"], "host_critical_queue_max_events"),
        normal_per_ip_rate=_pos(transport["normal_per_ip_rate"], "normal_per_ip_rate"),
        honey_critical_per_ip_rate=_pos(transport["honey_critical_per_ip_rate"], "honey_critical_per_ip_rate"),
        host_critical_per_ip_rate=_pos(transport["host_critical_per_ip_rate"], "host_critical_per_ip_rate"),
        per_ip_queued_cap=_pos(transport["per_ip_queued_cap"], "per_ip_queued_cap"),
        socket_receive_buffer_bytes=_pos(transport["socket_receive_buffer_bytes"], "socket_receive_buffer_bytes"),
        firewall_queue_max=_pos(firewall["queue_max"], "firewall.queue_max"),
        firewall_batch_max_ips=_pos(firewall["batch_max_ips"], "firewall.batch_max_ips"),
        firewall_batch_interval=float(firewall["batch_interval"]),
        firewall_batches_per_minute=_pos(firewall["batches_per_minute"], "firewall.batches_per_minute"),
        firewall_max_retry_seconds=_pos(firewall["max_retry_seconds"], "firewall.max_retry_seconds"),
        firewall_result_queue_max=_pos(firewall.get("result_queue_max", max(256, int(firewall["queue_max"]) + int(firewall["batch_max_ips"]))), "firewall.result_queue_max"),
        stats_flush_seconds=_pos(storage["stats_flush_seconds"], "stats_flush_seconds"),
        stats_flush_events=_pos(storage["stats_flush_events"], "stats_flush_events"),
        stats_ip_memory_max=_pos(storage["stats_ip_memory_max"], "stats_ip_memory_max"),
    )
    if not 0 <= cfg.observe_below <= cfg.rate_limit_at <= cfg.ban_at <= cfg.honeypot_ban_at:
        raise ValueError("reputation thresholds must be monotonic")
    if cfg.temporary_ban_seconds > 7 * 86400:
        raise ValueError("temporary ban TTL is capped at 7 days")
    if cfg.decay_points_per_day < 0:
        raise ValueError("decay_points_per_day must be >= 0")
    if cfg.decay_mode not in {"linear", "half_life"}:
        raise ValueError("decay_mode must be linear or half_life")
    if cfg.half_life_seconds <= 0:
        raise ValueError("half_life_seconds must be > 0")
    if not 0 <= cfg.honey_sender_uid <= 65535:
        raise ValueError("honey_sender_uid must be between 0 and 65535")
    if cfg.firewall_batch_interval <= 0:
        raise ValueError("firewall.batch_interval must be > 0")
    if cfg.per_ip_queued_cap > cfg.normal_queue_max_events:
        raise ValueError("per_ip_queued_cap cannot exceed normal queue")
    if not 32 <= cfg.ghost_ipv6_prefix_len <= 128:
        raise ValueError("ghost_ipv6_prefix_len must be between 32 and 128")
    if cfg.ghost_min_score < 0:
        raise ValueError("ghost_min_score must be >= 0")
    if cfg.ghost_restore_max_score < 0:
        raise ValueError("ghost_restore_max_score must be >= 0")
    if cfg.ghost_restore_max_score >= cfg.ban_at:
        raise ValueError("ghost_restore_max_score must be below ban_at")
    if cfg.checkpoint_max_backoff_seconds < cfg.checkpoint_interval_seconds:
        raise ValueError("checkpoint_max_backoff_seconds must be >= checkpoint_interval_seconds")
    if cfg.checkpoint_pressure_retry_seconds > cfg.checkpoint_max_backoff_seconds:
        raise ValueError("checkpoint_pressure_retry_seconds cannot exceed checkpoint_max_backoff_seconds")
    if cfg.wal_guard_interval_writes > 1024:
        raise ValueError("wal_guard_interval_writes cannot exceed 1024")
    if cfg.max_db_bytes < 1_048_576:
        raise ValueError("max_db_bytes must be >= 1 MiB")
    if not cfg.wal_soft_limit_bytes < cfg.wal_hard_limit_bytes < cfg.max_db_bytes:
        raise ValueError("wal limits must satisfy soft < hard < max_db_bytes")
    min_result_capacity = cfg.firewall_queue_max + cfg.firewall_batch_max_ips
    if cfg.firewall_result_queue_max < min_result_capacity:
        raise ValueError("firewall.result_queue_max must cover queued plus in-flight firewall work")
    return cfg
