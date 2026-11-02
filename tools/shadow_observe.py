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
import logging
import math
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
MAX_INPUT_ERROR_DETAILS = 50
MAX_FUTURE_TIMESTAMP_SKEW_SECONDS = 300.0
MAX_ISO_TIMESTAMP_DELTA_SECONDS = 1.0
log = logging.getLogger("agentix.shadow_observer")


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
        except (OSError, subprocess.TimeoutExpired) as exc:
            out[unit] = {
                "inspection_error": f"{type(exc).__name__}: {exc}"[:500],
            }
            continue

        if proc.returncode != 0:
            detail = (proc.stderr or "").strip()
            if not detail:
                detail = f"systemctl exited with status {proc.returncode}"
            out[unit] = {
                "inspection_error": detail[:500],
                "returncode": proc.returncode,
            }
            continue

        if not (proc.stdout or "").strip():
            out[unit] = {
                "inspection_error": "systemctl returned no properties",
                "returncode": proc.returncode,
            }
            continue

        props: dict[str, Any] = {}
        for line in proc.stdout.splitlines():
            key, _, value = line.partition("=")
            if key in {"ActiveState", "SubState"}:
                props[key] = value
            else:
                props[key] = _int(value)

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


def _sample_record_error(
    sample: Any, *, now: float | None = None
) -> str | None:
    """Validate one observation record before it enters the summary."""
    if not isinstance(sample, dict):
        return "record must be a JSON object"

    schema = sample.get("schema_version")
    if isinstance(schema, bool) or not isinstance(schema, int):
        return "schema_version must be an integer"
    if schema != SCHEMA_VERSION:
        return f"unsupported schema_version {schema}; expected {SCHEMA_VERSION}"

    ts = sample.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return "ts must be a finite number"

    try:
        timestamp = float(ts)
        if not math.isfinite(timestamp):
            return "ts must be a finite number"
    except (OverflowError, TypeError, ValueError):
        return "ts must be a finite number"

    reference_now = time.time() if now is None else now
    if timestamp > reference_now + MAX_FUTURE_TIMESTAMP_SKEW_SECONDS:
        return (
            "ts is too far in the future "
            f"(maximum clock skew {MAX_FUTURE_TIMESTAMP_SKEW_SECONDS:g}s)"
        )

    iso = sample.get("iso")
    if not isinstance(iso, str) or not iso.strip():
        return "iso must be a non-empty timezone-aware timestamp"

    try:
        parsed_iso = datetime.fromisoformat(
            iso.strip().replace("Z", "+00:00")
        )
        if parsed_iso.utcoffset() is None:
            return "iso timestamp must include a timezone"

        iso_timestamp = parsed_iso.timestamp()
    except (OverflowError, OSError, TypeError, ValueError):
        return "iso must be a valid timezone-aware timestamp"

    if abs(iso_timestamp - timestamp) > MAX_ISO_TIMESTAMP_DELTA_SECONDS:
        return (
            "iso timestamp does not match ts "
            f"(tolerance {MAX_ISO_TIMESTAMP_DELTA_SECONDS:g}s)"
        )

    sections = (
        "runtime", "ingress", "firewall", "ghost_admission",
        "storage", "host", "units", "mcp_health",
    )
    for name in sections:
        value = sample.get(name)
        if value is not None and not isinstance(value, dict):
            return f"{name} must be a JSON object"

    storage = sample.get("storage")
    if isinstance(storage, dict):
        checkpoint = storage.get("checkpoint")
        if checkpoint is not None and not isinstance(checkpoint, dict):
            return "storage.checkpoint must be a JSON object"

    units = sample.get("units")
    if isinstance(units, dict):
        for name, state in units.items():
            if not isinstance(state, dict):
                return f"units.{name} must be a JSON object"

    return None

def _record_input_issue(
    issues: dict[str, Any], path: Path, line_number: int, reason: str
) -> None:
    """Count rejected records and retain only a bounded number of details."""
    issues["rejected_records"] = int(issues.get("rejected_records", 0)) + 1
    details = issues.setdefault("details", [])

    if len(details) < MAX_INPUT_ERROR_DETAILS:
        details.append({
            "path": str(path),
            "line": line_number,
            "reason": reason,
        })
        log.warning(
            "OBSERVER_INPUT_REJECTED path=%s line=%d reason=%s",
            path, line_number, reason,
        )
    else:
        issues["details_truncated"] = True


def load_samples(
    paths: Iterable[Path],
    *,
    issues: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Load valid samples, rejecting corrupt and ambiguous records."""
    issue_state = issues if issues is not None else {}
    issue_state.setdefault("rejected_records", 0)
    issue_state.setdefault("details", [])
    issue_state.setdefault("details_truncated", False)

    reference_now = time.time()
    timestamp_groups: dict[
        float, list[tuple[dict[str, Any], Path, int]]
    ] = {}

    # Canonical path order makes diagnostics independent of CLI argument order.
    for path in sorted((Path(p) for p in paths), key=lambda item: str(item)):
        files = sorted(path.glob("shadow-*.jsonl")) if path.is_dir() else [path]

        for file_path in files:
            for line_number, raw_line in enumerate(
                file_path.read_text(encoding="utf-8").splitlines(), 1
            ):
                line = raw_line.strip()
                if not line:
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    _record_input_issue(
                        issue_state,
                        file_path,
                        line_number,
                        f"invalid JSON: {exc.msg}",
                    )
                    continue

                reason = _sample_record_error(record, now=reference_now)
                if reason is not None:
                    _record_input_issue(
                        issue_state, file_path, line_number, reason
                    )
                    continue

                timestamp = float(record["ts"])
                timestamp_groups.setdefault(timestamp, []).append(
                    (record, file_path, line_number)
                )

    samples: list[dict[str, Any]] = []

    for timestamp in sorted(timestamp_groups):
        group = timestamp_groups[timestamp]

        if len(group) > 1:
            # No sequence ID exists to establish which same-time snapshot
            # is authoritative. Reject every record at this timestamp.
            for _, file_path, line_number in sorted(
                group, key=lambda item: (str(item[1]), item[2])
            ):
                _record_input_issue(
                    issue_state,
                    file_path,
                    line_number,
                    f"duplicate timestamp {timestamp}; ordering is ambiguous",
                )
            continue

        samples.append(group[0][0])

    return samples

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


def _input_integrity(issues: dict[str, Any] | None) -> dict[str, Any]:
    if not issues:
        issues = {}
    details = issues.get("details", [])
    if not isinstance(details, list):
        details = []
    details = [item for item in details if isinstance(item, dict)]
    details = sorted(
        details,
        key=lambda item: (
            str(item.get("path", "")),
            str(item.get("line", "")),
            str(item.get("reason", "")),
        ),
    )
    try:
        rejected = max(0, int(issues.get("rejected_records", 0)))
    except (TypeError, ValueError):
        rejected = 0
    return {
        "rejected_records": rejected,
        "details": details[:MAX_INPUT_ERROR_DETAILS],
        "details_truncated": bool(
            issues.get("details_truncated")
            or len(details) > MAX_INPUT_ERROR_DETAILS
        ),
    }


def _append_integrity_anomalies(
    anomalies: list[str], integrity: dict[str, Any]
) -> None:
    rejected = integrity["rejected_records"]
    if rejected:
        label = "record" if rejected == 1 else "records"
        anomalies.append(
            f"{rejected} invalid sample {label} rejected while loading input"
        )
    if integrity["details_truncated"]:
        anomalies.append(
            f"input error details truncated after {MAX_INPUT_ERROR_DETAILS} records"
        )


def summarize(
    samples: list[dict[str, Any]],
    *,
    gap_seconds: float = 7200.0,
    load_issues: dict[str, Any] | None = None,
) -> dict[str, Any]:
    integrity = _input_integrity(load_issues)
    anomalies: list[str] = []

    if not samples:
        anomalies.append("no samples")
        _append_integrity_anomalies(anomalies, integrity)
        return {
            "samples": 0,
            "input_integrity": integrity,
            "anomalies": anomalies,
        }

    ts = [float(s["ts"]) for s in samples]
    span = ts[-1] - ts[0]
    max_gap = max((b - a for a, b in zip(ts, ts[1:])), default=0.0)

    counters = {k: counter_delta(_get(s, "runtime", k) for s in samples) for k in COUNTERS}
    ingress = {k: counter_delta(_get(s, "ingress", k) for s in samples) for k in INGRESS_COUNTERS}
    checkpoint = {k: counter_delta(_get(s, "storage", "checkpoint", k) for s in samples) for k in CHECKPOINT_COUNTERS}
    firewall_shed_reason_names = (
        "queue_full",
        "retry_expired",
        "retry_queue_full",
    )
    firewall = {
        k: counter_delta(_get(s, "firewall", k) for s in samples)
        for k in ("applied", "errors", "total_shed")
    }
    firewall["shed_reasons"] = {
        name: counter_delta(_get(s, "firewall", name) for s in samples)
        for name in firewall_shed_reason_names
    }

    units: dict[str, Any] = {}

    systemd_unavailable = sum(
        1 for s in samples
        if "units" in s and s.get("units") is None
    )
    if systemd_unavailable:
        anomalies.append(
            f"systemd inspection unavailable in {systemd_unavailable}/{len(samples)} samples"
        )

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
        inspection_errors = sum(
            1 for _, record in rows if record.get("inspection_error")
        )
        restarts = counter_delta(r.get("NRestarts") for _, r in rows)
        start_changes = max(
            0,
            len({
                r.get("ActiveEnterTimestampMonotonic")
                for _, r in rows
                if r.get("ActiveEnterTimestampMonotonic")
            }) - 1,
        )

        units[unit] = {
            "restarts": restarts,
            "start_changes": start_changes,
            "samples_not_active": not_active,
            "inspection_errors": inspection_errors,
            "memory_current_bytes": gauge(r.get("MemoryCurrent") for _, r in rows),
            "rss_kib": gauge(r.get("rss_kib") for _, r in rows),
            "avg_cpu_percent": cpu_pct,
        }
        if restarts:
            anomalies.append(
                f"{unit}: restarted {restarts} time(s) according to systemd NRestarts"
            )
        if start_changes:
            anomalies.append(
                f"{unit}: activation timestamp changed {start_changes} time(s)"
            )
        if inspection_errors:
            anomalies.append(
                f"{unit}: systemd inspection failed in {inspection_errors}/{len(rows)} samples"
            )
        if not_active:
            anomalies.append(f"{unit}: not active in {not_active}/{len(states)} samples")

    runtime_states: dict[str, int] = {}
    for s in samples:
        st = str(_get(s, "runtime", "state"))
        runtime_states[st] = runtime_states.get(st, 0) + 1

    agentix_versions = sorted({
        version.strip()
        for s in samples
        for version in [_get(s, "runtime", "agentix_version")]
        if isinstance(version, str) and version.strip()
    })
    if len(agentix_versions) > 1:
        anomalies.append(
            f"mixed Agentix versions during observation: {agentix_versions}"
        )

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

    controller_shed = firewall["total_shed"]
    shed_reasons = firewall["shed_reasons"]

    if controller_shed:
        anomalies.append(
            f"firewall controller shed increased by {controller_shed}"
        )

    if (
        controller_shed is not None
        and all(value is not None for value in shed_reasons.values())
    ):
        reason_total = sum(shed_reasons.values())
        if reason_total != controller_shed:
            anomalies.append(
                "firewall controller shed counters inconsistent: "
                f"total={controller_shed}, reasons={reason_total}"
            )
    drop_categories = (
        "per_ip_dropped",
        "per_ip_queue_dropped",
        "global_queue_dropped",
    )
    category_values = [ingress.get(name) for name in drop_categories]
    category_total = (
        sum(category_values)
        if all(value is not None for value in category_values)
        else None
    )

    dropped = ingress.get("queue_dropped")
    if dropped is None and category_total is not None:
        # Older or partial snapshots may not contain the authoritative total.
        dropped = category_total

    if dropped is not None and category_total is not None:
        if dropped != category_total:
            anomalies.append(
                "ingress drop counters inconsistent: "
                f"total={dropped}, categories={category_total}"
            )

    if dropped:
        anomalies.append(f"ingress dropped {dropped} events")
    elif dropped is None and any(value is not None for value in category_values):
        anomalies.append(
            "ingress drop total unavailable and category counters incomplete"
        )
    if any(_get(s, "storage", "storage_pressure") for s in samples):
        anomalies.append("storage_pressure was true in at least one sample")
    mcp = [s.get("mcp_health") for s in samples if s.get("mcp_health") is not None]
    mcp_fail = sum(1 for m in mcp if not m.get("ok"))
    if mcp_fail:
        anomalies.append(f"MCP health failed in {mcp_fail}/{len(mcp)} samples")

    _append_integrity_anomalies(anomalies, integrity)
    covered = (
        max_gap <= gap_seconds
        and not enforcement_on
        and integrity["rejected_records"] == 0
    )
    return {
        "samples": len(samples),
        "input_integrity": integrity,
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
        "agentix_versions": agentix_versions,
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
    load_issues = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }
    samples = load_samples(
        (Path(p) for p in args.paths),
        issues=load_issues,
    )
    summary = summarize(
        samples,
        gap_seconds=args.gap_hours * 3600,
        load_issues=load_issues,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
