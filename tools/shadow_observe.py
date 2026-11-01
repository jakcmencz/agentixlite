#!/usr/bin/env python3
"""Read-only Shadow Mode observation for a real Agentix host.

``sample``    appends one JSON line with runtime, systemd, process, storage and
              host measurements to ``<state_dir>/observe/shadow-YYYYMMDD.jsonl``.
``summarize`` reduces those lines to coverage, counter deltas, gauge ranges and
              anomalies for the 24-hour observation gate and the 7-day evidence gate.

The tool never writes configuration, never touches nftables and never opens the
SQLite database; it only reads files, ``/proc``, ``systemctl show`` and the
loopback MCP health endpoint.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentix.config import load_config  # noqa: E402
from agentix.runtime import read_status, runtime_state  # noqa: E402

SCHEMA_VERSION = 1
UNITS = ("agentix", "agentix-nft", "agentix-honey", "agentix-honeypot-port", "agentix-mcp")
UNIT_PROPS = ("ActiveState", "SubState", "MainPID", "NRestarts", "MemoryCurrent", "CPUUsageNSec", "ActiveEnterTimestampMonotonic")
COUNTERS = (
    "events_processed", "processing_errors", "load_high_events", "storage_shed", "stats_flush_shed",
    "candidate_bans", "bans", "firewall_shed",
)
INGRESS_COUNTERS = (
    "received", "queue_dropped", "per_ip_dropped", "per_ip_queue_dropped", "global_queue_dropped",
    "invalid", "credential_rejected", "flood_markers", "listener_errors",
)
CHECKPOINT_COUNTERS = ("attempts", "busy", "no_progress", "truncate_attempts", "truncate_successes")
DAY = 86400.0


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _proc_rss_kib(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def systemd_units(units: Iterable[str] = UNITS) -> dict[str, dict[str, Any]] | None:
    if shutil.which("systemctl") is None:
        return None
    out: dict[str, dict[str, Any]] = {}
    for unit in units:
        try:
            proc = subprocess.run(
                ["systemctl", "show", f"{unit}.service", "--property=" + ",".join(UNIT_PROPS)],
                capture_output=True, text=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        props: dict[str, Any] = {}
        for line in proc.stdout.splitlines():
            key, _, value = line.partition("=")
            if key in {"ActiveState", "SubState"}:
                props[key] = value
            else:
                props[key] = _int(value)  # "[not set]" / "infinity" -> None
        pid = props.get("MainPID") or 0
        if pid:
            props["rss_kib"] = _proc_rss_kib(pid)
        out[unit] = props
    return out


def host_metrics() -> dict[str, Any]:
    host: dict[str, Any] = {}
    try:
        host["loadavg_1m"] = float(Path("/proc/loadavg").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                host[line.split(":")[0].lower() + "_kib"] = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return host


def mcp_health(url: str, timeout: float = 1.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # loopback only, read-only GET
            return {"ok": 200 <= resp.status < 300, "status": resp.status, "latency_ms": round((time.monotonic() - started) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001 - recorded, never raised
        return {"ok": False, "error": type(exc).__name__}


def take_sample(config_path: str, *, use_systemd: bool = True, mcp_url: str | None = "http://127.0.0.1:8765/health", now: float | None = None) -> dict[str, Any]:
    cfg = load_config(config_path)
    now = time.time() if now is None else now
    runtime = runtime_state(read_status(cfg.runtime_status_path), now=now)
    db = Path(cfg.db_path)
    sample: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ts": round(now, 3),
        "iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "enforcement": "on" if cfg.enforcement_enabled else "shadow",
        "runtime": {
            "state": runtime.get("state"),
            "pid": runtime.get("pid"),
            "age_seconds": runtime.get("age_seconds"),
            "agentix_version": runtime.get("agentix_version"),
            "started_at": runtime.get("started_at"),
            "pressure_mode": runtime.get("pressure_mode"),
            "listeners_alive": runtime.get("listeners_alive"),
            "listener_error": runtime.get("listener_error"),
            "queues": runtime.get("queues"),
            **{k: runtime.get(k) for k in COUNTERS},
        },
        "ingress": {k: (runtime.get("ingress") or {}).get(k) for k in INGRESS_COUNTERS},
        "firewall": runtime.get("firewall") or {},
        "ghost_admission": runtime.get("ghost_admission") or {},
        "storage": {
            "db_bytes": _file_size(db),
            "wal_bytes": _file_size(db.with_name(db.name + "-wal")),
            "storage_pressure": (runtime.get("storage") or {}).get("storage_pressure"),
            "actors": (runtime.get("storage") or {}).get("actors"),
            "ghosts": (runtime.get("storage") or {}).get("ghosts"),
            "checkpoint": {k: ((runtime.get("storage") or {}).get("wal_guard") or {}).get(k) for k in (*CHECKPOINT_COUNTERS, "backoff_seconds", "last_duration_ms", "wal_guard_last_bytes")},
        },
        "host": host_metrics(),
    }
    if use_systemd:
        sample["units"] = systemd_units()
    if mcp_url:
        sample["mcp_health"] = mcp_health(mcp_url)
    return sample


def append_sample(sample: dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    day = datetime.fromtimestamp(sample["ts"], timezone.utc).strftime("%Y%m%d")
    path = out_dir / f"shadow-{day}.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(sample, separators=(",", ":"), sort_keys=True) + "\n")
    return path


def load_samples(paths: Iterable[Path]) -> list[dict[str, Any]]:
    samples = []
    for path in paths:
        files = sorted(path.glob("shadow-*.jsonl")) if path.is_dir() else [path]
        for f in files:
            for line in f.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    try:
                        samples.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    return sorted(samples, key=lambda s: s.get("ts", 0))


def counter_delta(values: Iterable[Any]) -> int | None:
    """Sum of increments; a decrease is treated as a daemon restart (counter reset)."""
    total, prev, seen = 0, None, False
    for raw in values:
        v = _int(raw)
        if v is None:
            continue
        seen = True
        if prev is not None:
            total += v - prev if v >= prev else v
        prev = v
    return total if seen else None


def gauge(values: Iterable[Any]) -> dict[str, float] | None:
    nums = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not nums:
        return None
    return {"min": min(nums), "max": max(nums), "last": nums[-1]}


def _get(sample: dict[str, Any], *path: str) -> Any:
    cur: Any = sample
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def summarize(samples: list[dict[str, Any]], *, gap_seconds: float = 7200.0) -> dict[str, Any]:
    if not samples:
        return {"samples": 0, "anomalies": ["no samples"]}
    ts = [float(s["ts"]) for s in samples]
    span = ts[-1] - ts[0]
    max_gap = max((b - a for a, b in zip(ts, ts[1:])), default=0.0)
    anomalies: list[str] = []

    counters = {k: counter_delta(_get(s, "runtime", k) for s in samples) for k in COUNTERS}
    ingress = {k: counter_delta(_get(s, "ingress", k) for s in samples) for k in INGRESS_COUNTERS}
    checkpoint = {k: counter_delta(_get(s, "storage", "checkpoint", k) for s in samples) for k in CHECKPOINT_COUNTERS}
    firewall = {k: counter_delta(_get(s, "firewall", k) for s in samples) for k in ("applied", "errors", "total_shed")}

    units: dict[str, Any] = {}
    unit_names = sorted({u for s in samples for u in (s.get("units") or {})})
    for unit in unit_names:
        rows = [(float(s["ts"]), (s.get("units") or {}).get(unit) or {}) for s in samples]
        cpu = [(t, r.get("CPUUsageNSec")) for t, r in rows if isinstance(r.get("CPUUsageNSec"), int)]
        cpu_pct = None
        if len(cpu) >= 2 and cpu[-1][0] > cpu[0][0]:
            used = counter_delta(v for _, v in cpu) or 0
            cpu_pct = round(100.0 * used / 1e9 / (cpu[-1][0] - cpu[0][0]), 3)
        states = [r.get("ActiveState") for _, r in rows if r.get("ActiveState")]
        not_active = sum(1 for st in states if st != "active")
        units[unit] = {
            "restarts": counter_delta(r.get("NRestarts") for _, r in rows),
            "start_changes": max(0, len({r.get("ActiveEnterTimestampMonotonic") for _, r in rows if r.get("ActiveEnterTimestampMonotonic")}) - 1),
            "samples_not_active": not_active,
            "memory_current_bytes": gauge(r.get("MemoryCurrent") for _, r in rows),
            "rss_kib": gauge(r.get("rss_kib") for _, r in rows),
            "avg_cpu_percent": cpu_pct,
        }
        if not_active:
            anomalies.append(f"{unit}: not active in {not_active}/{len(states)} samples")

    runtime_states: dict[str, int] = {}
    for s in samples:
        st = str(_get(s, "runtime", "state"))
        runtime_states[st] = runtime_states.get(st, 0) + 1
    enforcement_on = sum(1 for s in samples if s.get("enforcement") != "shadow")
    if enforcement_on:
        anomalies.append(f"enforcement was ON in {enforcement_on} samples (Shadow Mode run is invalid)")
    if any(st != "running" for st in runtime_states):
        anomalies.append(f"runtime state not 'running' in some samples: {runtime_states}")
    if max_gap > gap_seconds:
        anomalies.append(f"sampling gap of {max_gap / 3600:.1f} h exceeds {gap_seconds / 3600:.1f} h")
    for name, value in (("storage_shed", counters["storage_shed"]), ("firewall_shed", counters["firewall_shed"]), ("processing_errors", counters["processing_errors"])):
        if value:
            anomalies.append(f"{name} increased by {value}")
    dropped = sum(v or 0 for k, v in ingress.items() if k.endswith("dropped"))
    if dropped:
        anomalies.append(f"ingress dropped {dropped} events")
    if any(_get(s, "storage", "storage_pressure") for s in samples):
        anomalies.append("storage_pressure was true in at least one sample")
    mcp = [s.get("mcp_health") for s in samples if s.get("mcp_health") is not None]
    mcp_fail = sum(1 for m in mcp if not m.get("ok"))
    if mcp_fail:
        anomalies.append(f"MCP health failed in {mcp_fail}/{len(mcp)} samples")

    covered = max_gap <= gap_seconds and not enforcement_on
    return {
        "samples": len(samples),
        "first": samples[0].get("iso"),
        "last": samples[-1].get("iso"),
        "span_hours": round(span / 3600, 2),
        "max_gap_minutes": round(max_gap / 60, 1),
        "gates": {
            "observation_24h_covered": covered and span >= DAY,
            "evidence_7d_covered": covered and span >= 7 * DAY,
            "note": "Coverage only. Candidate-ban precision and false positives must still be reviewed by a human against proxy/application logs.",
        },
        "runtime_states": runtime_states,
        "counters_delta": counters,
        "ingress_delta": ingress,
        "checkpoint_delta": checkpoint,
        "firewall_delta": firewall,
        "storage": {
            "db_bytes": gauge(_get(s, "storage", "db_bytes") for s in samples),
            "wal_bytes": gauge(_get(s, "storage", "wal_bytes") for s in samples),
            "actors": gauge(_get(s, "storage", "actors") for s in samples),
            "ghosts": gauge(_get(s, "storage", "ghosts") for s in samples),
        },
        "units": units,
        "mcp_health": {"samples": len(mcp), "failed": mcp_fail, "latency_ms": gauge(m.get("latency_ms") for m in mcp)},
        "host_mem_available_kib": gauge(_get(s, "host", "memavailable_kib") for s in samples),
        "anomalies": anomalies,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sample", help="append one observation sample")
    s.add_argument("--config", default="/opt/agentix/config.toml")
    s.add_argument("--out-dir", default=None, help="default: <dir of db_path>/observe")
    s.add_argument("--mcp-url", default="http://127.0.0.1:8765/health", help="empty string disables the check")
    s.add_argument("--no-systemd", action="store_true")
    s.add_argument("--stdout", action="store_true", help="print the sample instead of appending it")
    m = sub.add_parser("summarize", help="summarize collected samples")
    m.add_argument("paths", nargs="*", default=["/var/lib/agentix/observe"])
    m.add_argument("--gap-hours", type=float, default=2.0)
    args = ap.parse_args(argv)

    if args.command == "sample":
        sample = take_sample(args.config, use_systemd=not args.no_systemd, mcp_url=args.mcp_url or None)
        if args.stdout:
            print(json.dumps(sample, indent=2, sort_keys=True))
            return 0
        out_dir = Path(args.out_dir) if args.out_dir else Path(load_config(args.config).db_path).parent / "observe"
        print(append_sample(sample, out_dir))
        return 0
    print(json.dumps(summarize(load_samples(Path(p) for p in args.paths), gap_seconds=args.gap_hours * 3600), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
