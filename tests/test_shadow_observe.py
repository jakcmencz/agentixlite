import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import shadow_observe as so  # noqa: E402


def _config(tmp_path, enforcement=False):
    src = (Path(__file__).resolve().parents[1] / "config.toml").read_text(encoding="utf-8")
    src = src.replace("/var/lib/agentix/agentix.db", str(tmp_path / "agentix.db"))
    src = src.replace("/run/agentix/status.json", str(tmp_path / "status.json"))
    if enforcement:
        src = src.replace("enforcement_enabled = false", "enforcement_enabled = true")
    path = tmp_path / "config.toml"
    path.write_text(src, encoding="utf-8")
    return path


def _status(tmp_path, **extra):
    payload = {
        "schema_version": 1, "pid": os.getpid(), "state": "running", "updated_at": time.time(),
        "events_processed": 10, "storage_shed": 0, "firewall_shed": 0, "candidate_bans": 1,
        "storage": {"actors": 3, "ghosts": 1, "storage_pressure": False, "wal_guard": {"attempts": 2}},
        "ingress": {"received": 12, "queue_dropped": 0},
        "firewall": {"applied": 0, "errors": 0, "total_shed": 0},
    }
    payload.update(extra)
    (tmp_path / "status.json").write_text(json.dumps(payload), encoding="utf-8")


def test_sample_is_read_only_and_records_shadow(tmp_path):
    cfg = _config(tmp_path)
    _status(tmp_path)
    (tmp_path / "agentix.db").write_bytes(b"x" * 4096)
    (tmp_path / "agentix.db-wal").write_bytes(b"x" * 128)
    before = sorted(p.name for p in tmp_path.iterdir())
    sample = so.take_sample(str(cfg), use_systemd=False, mcp_url=None)
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    assert sample["enforcement"] == "shadow"
    assert sample["runtime"]["state"] == "running"
    assert sample["runtime"]["events_processed"] == 10
    assert sample["storage"]["db_bytes"] == 4096
    assert sample["storage"]["wal_bytes"] == 128
    assert sample["storage"]["checkpoint"]["attempts"] == 2
    assert sample["ingress"]["received"] == 12
    assert "units" not in sample and "mcp_health" not in sample


def test_sample_without_daemon_reports_unknown(tmp_path):
    sample = so.take_sample(str(_config(tmp_path)), use_systemd=False, mcp_url=None)
    assert sample["runtime"]["state"] == "unknown"
    assert sample["storage"]["db_bytes"] is None


def test_mcp_health_failure_is_recorded_not_raised():
    result = so.mcp_health("http://127.0.0.1:9/health", timeout=0.2)
    assert result["ok"] is False and "error" in result


def test_append_and_cli_roundtrip(tmp_path, capsys):
    cfg = _config(tmp_path)
    _status(tmp_path)
    out = tmp_path / "observe"
    assert so.main(["sample", "--config", str(cfg), "--out-dir", str(out), "--no-systemd", "--mcp-url", ""]) == 0
    files = list(out.glob("shadow-*.jsonl"))
    assert len(files) == 1 and len(files[0].read_text().splitlines()) == 1
    capsys.readouterr()
    assert so.main(["summarize", str(out)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["samples"] == 1


def test_counter_delta_handles_restart_reset():
    assert so.counter_delta([10, 15, 3, 8]) == 5 + 3 + 5
    assert so.counter_delta([None, None]) is None


def _synthetic(hours, step_h=1.0, **over):
    t0 = 1_700_000_000.0
    rows = []
    for i in range(int(hours / step_h) + 1):
        ts = t0 + i * step_h * 3600
        rows.append({
            "ts": ts, "iso": str(ts), "enforcement": over.get("enforcement", "shadow"),
            "runtime": {"state": "running", "events_processed": 100 * i, "storage_shed": over.get("shed", 0) * i, "firewall_shed": 0, "processing_errors": 0},
            "ingress": {"received": 100 * i, "queue_dropped": 0},
            "storage": {"db_bytes": 1000 + i, "wal_bytes": 10, "storage_pressure": False, "checkpoint": {"attempts": i}},
            "firewall": {"applied": 0},
            "units": {"agentix": {"ActiveState": "active", "NRestarts": 0, "CPUUsageNSec": int(i * step_h * 3600 * 1e9 * 0.02), "MemoryCurrent": 50_000_000, "ActiveEnterTimestampMonotonic": 1}},
            "mcp_health": {"ok": True, "latency_ms": 1.0},
        })
    return rows


def test_summary_gates_and_metrics():
    s = so.summarize(_synthetic(24))
    assert s["gates"]["observation_24h_covered"] is True
    assert s["gates"]["evidence_7d_covered"] is False
    assert s["counters_delta"]["events_processed"] == 2400
    assert s["units"]["agentix"]["avg_cpu_percent"] == 2.0
    assert s["units"]["agentix"]["restarts"] == 0
    assert s["anomalies"] == []
    assert so.summarize(_synthetic(7 * 24, step_h=2.0))["gates"]["evidence_7d_covered"] is True


def test_summary_flags_enforcement_gaps_and_shedding():
    rows = _synthetic(24, shed=1)
    rows[5]["enforcement"] = "on"
    del rows[10:14]
    s = so.summarize(rows)
    assert s["gates"]["observation_24h_covered"] is False
    text = " ".join(s["anomalies"])
    assert "enforcement was ON" in text and "sampling gap" in text and "storage_shed" in text


def test_observe_units_are_unprivileged_and_installed():
    root = Path(__file__).resolve().parents[1]
    unit = (root / "systemd/agentix-observe.service").read_text(encoding="utf-8")
    assert "User=agentix" in unit and "CAP_NET_ADMIN" not in unit and "ReadWritePaths=/var/lib/agentix/observe" in unit
    setup = (root / "deploy/setup.sh").read_text(encoding="utf-8")
    assert "agentix-observe.timer" in setup
    tool = (root / "tools/shadow_observe.py").read_text(encoding="utf-8")
    assert "import sqlite3" not in tool and '"nft"' not in tool
