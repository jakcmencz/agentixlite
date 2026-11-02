import json
import os
import sys
import time
from pathlib import Path
from datetime import datetime, timezone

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
            "schema_version": 1,
            "ts": ts,
            "iso": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
            "enforcement": over.get("enforcement", "shadow"),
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


def _valid_integrity_sample(ts=1_700_000_000):
    return {
        "schema_version": 1,
        "ts": ts,
        "iso": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
        "enforcement": "shadow",
        "runtime": {"state": "running"},
        "ingress": {},
        "firewall": {},
        "ghost_admission": {},
        "storage": {"checkpoint": {}},
        "host": {},
    }


def test_load_samples_reports_corrupt_jsonl_records(tmp_path, caplog):
    path = tmp_path / "corrupt.jsonl"
    rows = [
        json.dumps(_valid_integrity_sample()),
        '{"ts": invalid JSON',
        json.dumps(_valid_integrity_sample(1_700_000_060)),
    ]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    issues = {"rejected_records": 0, "details": [], "details_truncated": False}
    samples = so.load_samples([path], issues=issues)

    assert len(samples) == 2
    assert issues["rejected_records"] == 1
    assert issues["details"][0]["path"] == str(path)
    assert issues["details"][0]["line"] == 2
    assert "OBSERVER_INPUT_REJECTED" in caplog.text

    summary = so.summarize(samples, load_issues=issues)

    assert summary["input_integrity"]["rejected_records"] == 1
    assert any("1 invalid sample record" in item for item in summary["anomalies"])


def test_load_samples_rejects_invalid_json_record_shapes(tmp_path):
    path = tmp_path / "invalid-shapes.jsonl"

    invalid_rows = [
        "[]",
        "null",
        "{}",
        json.dumps({**_valid_integrity_sample(), "ts": "not-a-number"}),
        json.dumps({**_valid_integrity_sample(), "runtime": []}),
        json.dumps({**_valid_integrity_sample(), "units": []}),
        json.dumps({**_valid_integrity_sample(), "mcp_health": []}),
    ]

    rows = invalid_rows + [json.dumps(_valid_integrity_sample(1_700_000_100))]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    issues = {"rejected_records": 0, "details": [], "details_truncated": False}
    samples = so.load_samples([path], issues=issues)

    assert len(samples) == 1
    assert samples[0]["ts"] == 1_700_000_100
    assert issues["rejected_records"] == len(invalid_rows)
    assert [item["line"] for item in issues["details"]] == list(range(1, 8))

    summary = so.summarize(samples, load_issues=issues)

    assert summary["samples"] == 1
    assert summary["input_integrity"]["rejected_records"] == 7
    assert any("7 invalid sample records" in item for item in summary["anomalies"])


def test_summary_reports_when_all_input_records_are_rejected():
    issues = {
        "rejected_records": 2,
        "details": [
            {"path": "bad.jsonl", "line": 1, "reason": "invalid JSON"},
            {"path": "bad.jsonl", "line": 2, "reason": "missing ts"},
        ],
        "details_truncated": False,
    }

    summary = so.summarize([], load_issues=issues)

    assert summary["samples"] == 0
    assert summary["input_integrity"]["rejected_records"] == 2
    assert any("no samples" in item for item in summary["anomalies"])
    assert any("2 invalid sample records" in item for item in summary["anomalies"])


def test_rejected_input_invalidates_both_coverage_gates():
    rows = _synthetic(7 * 24, step_h=2.0)
    issues = {
        "rejected_records": 1,
        "details": [
            {"path": "shadow-corrupt.jsonl", "line": 42,
             "reason": "invalid JSON"}
        ],
        "details_truncated": False,
    }

    summary = so.summarize(rows, load_issues=issues)

    assert summary["samples"] == len(rows)
    assert summary["input_integrity"]["rejected_records"] == 1
    assert summary["gates"]["observation_24h_covered"] is False
    assert summary["gates"]["evidence_7d_covered"] is False
    assert any(
        "invalid sample record" in item
        for item in summary["anomalies"]
    )


def _strict_observer_sample(ts, *, schema_version=1, events=0, iso=None):
    sample = {
        "schema_version": schema_version,
        "ts": ts,
        "iso": iso or datetime.fromtimestamp(
            ts, timezone.utc
        ).isoformat(),
        "enforcement": "shadow",
        "runtime": {
            "state": "running",
            "events_processed": events,
            "processing_errors": 0,
            "storage_shed": 0,
            "firewall_shed": 0,
        },
        "ingress": {},
        "firewall": {},
        "ghost_admission": {},
        "storage": {"checkpoint": {}},
        "host": {},
    }
    return sample


def test_loader_rejects_unknown_missing_and_invalid_schema_versions(tmp_path):
    path = tmp_path / "schemas.jsonl"

    valid = _strict_observer_sample(1_700_000_000)
    unknown = _strict_observer_sample(
        1_700_000_001, schema_version=999
    )
    missing = _strict_observer_sample(1_700_000_002)
    del missing["schema_version"]
    boolean_version = _strict_observer_sample(
        1_700_000_003, schema_version=True
    )

    path.write_text(
        "\n".join(map(json.dumps, [
            valid, unknown, missing, boolean_version
        ])) + "\n",
        encoding="utf-8",
    )

    issues = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }
    samples = so.load_samples([path], issues=issues)

    assert len(samples) == 1
    assert samples[0]["schema_version"] == 1
    assert issues["rejected_records"] == 3


def test_loader_rejects_timestamps_beyond_clock_skew_tolerance(tmp_path):
    path = tmp_path / "future.jsonl"
    now = time.time()

    within_tolerance = _strict_observer_sample(now + 60)
    too_far = _strict_observer_sample(now + 3600)

    path.write_text(
        "\n".join(map(json.dumps, [within_tolerance, too_far])) + "\n",
        encoding="utf-8",
    )

    issues = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }
    samples = so.load_samples([path], issues=issues)

    assert len(samples) == 1
    assert abs(samples[0]["ts"] - (now + 60)) < 1
    assert issues["rejected_records"] == 1
    assert "future" in issues["details"][0]["reason"].lower()


def test_loader_rejects_invalid_or_mismatched_iso_timestamps(tmp_path):
    path = tmp_path / "iso-mismatch.jsonl"
    ts = 1_700_000_000

    valid = _strict_observer_sample(ts)
    mismatch = _strict_observer_sample(
        ts + 3600,
        iso=datetime.fromtimestamp(ts, timezone.utc).isoformat(),
    )
    invalid = _strict_observer_sample(ts + 7200, iso="not-a-date")
    naive = _strict_observer_sample(
        ts + 10800,
        iso="2023-11-14T22:13:20",
    )

    path.write_text(
        "\n".join(map(json.dumps, [valid, mismatch, invalid, naive])) + "\n",
        encoding="utf-8",
    )

    issues = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }
    samples = so.load_samples([path], issues=issues)

    assert len(samples) == 1
    assert samples[0]["ts"] == ts
    assert issues["rejected_records"] == 3


def test_duplicate_timestamps_do_not_make_counter_delta_order_dependent(tmp_path):
    t0 = 1_700_000_000

    file_a = tmp_path / "a.jsonl"
    file_b = tmp_path / "b.jsonl"

    rows_a = [
        _strict_observer_sample(t0, events=0),
        _strict_observer_sample(t0 + 7200, events=100),
        _strict_observer_sample(t0 + 14400, events=1100),
    ]
    rows_b = [
        _strict_observer_sample(t0 + 7200, events=1000),
    ]

    file_a.write_text(
        "\n".join(map(json.dumps, rows_a)) + "\n",
        encoding="utf-8",
    )
    file_b.write_text(
        "\n".join(map(json.dumps, rows_b)) + "\n",
        encoding="utf-8",
    )

    issues_ab = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }
    issues_ba = {
        "rejected_records": 0,
        "details": [],
        "details_truncated": False,
    }

    samples_ab = so.load_samples(
        [file_a, file_b], issues=issues_ab
    )
    samples_ba = so.load_samples(
        [file_b, file_a], issues=issues_ba
    )

    delta_ab = so.counter_delta(
        row["runtime"]["events_processed"] for row in samples_ab
    )
    delta_ba = so.counter_delta(
        row["runtime"]["events_processed"] for row in samples_ba
    )

    assert delta_ab == delta_ba
    assert delta_ab == 1100
    assert len(samples_ab) == 2
    assert len(samples_ba) == 2
    assert issues_ab["rejected_records"] == 2
    assert issues_ba["rejected_records"] == 2


def test_ingress_drop_total_does_not_double_count_categories():
    rows = _synthetic(2)

    for index, row in enumerate(rows):
        dropped = index * 14
        row["ingress"].update({
            "queue_dropped": dropped,
            "per_ip_dropped": 0,
            "per_ip_queue_dropped": dropped,
            "global_queue_dropped": 0,
        })

    summary = so.summarize(rows)

    assert summary["ingress_delta"]["queue_dropped"] == 28
    assert summary["ingress_delta"]["per_ip_queue_dropped"] == 28
    assert "ingress dropped 28 events" in summary["anomalies"]
    assert "ingress dropped 56 events" not in summary["anomalies"]


def test_ingress_drop_categories_are_fallback_when_total_missing():
    rows = _synthetic(2)

    for index, row in enumerate(rows):
        dropped = index * 14
        row["ingress"].pop("queue_dropped")
        row["ingress"].update({
            "per_ip_dropped": 0,
            "per_ip_queue_dropped": dropped,
            "global_queue_dropped": 0,
        })

    summary = so.summarize(rows)

    assert summary["ingress_delta"]["queue_dropped"] is None
    assert summary["ingress_delta"]["per_ip_queue_dropped"] == 28
    assert "ingress dropped 28 events" in summary["anomalies"]


def test_ingress_drop_counter_mismatch_is_reported():
    rows = _synthetic(2)

    for index, row in enumerate(rows):
        dropped = index * 14
        row["ingress"].update({
            "queue_dropped": dropped,
            "per_ip_dropped": 0,
            "per_ip_queue_dropped": dropped // 2,
            "global_queue_dropped": 0,
        })

    summary = so.summarize(rows)

    assert "ingress dropped 28 events" in summary["anomalies"]
    assert any(
        "ingress drop counters inconsistent" in item
        for item in summary["anomalies"]
    )


def test_systemd_units_records_command_failure_and_preserves_other_units():
    from types import SimpleNamespace
    from unittest.mock import patch

    failed = SimpleNamespace(
        returncode=1,
        stdout="",
        stderr="System has not been booted with systemd",
    )
    success = SimpleNamespace(
        returncode=0,
        stdout="ActiveState=active\nSubState=running\nNRestarts=2\n",
        stderr="",
    )

    with patch.object(so.shutil, "which", return_value="/usr/bin/systemctl"):
        with patch.object(
            so.subprocess, "run", side_effect=[failed, success]
        ):
            result = so.systemd_units(["agentix", "agentix-mcp"])

    assert result is not None
    assert result["agentix"]["inspection_error"] == (
        "System has not been booted with systemd"
    )
    assert result["agentix"]["returncode"] == 1
    assert result["agentix-mcp"]["ActiveState"] == "active"


def test_systemd_units_records_timeout_instead_of_omitting_unit():
    from unittest.mock import patch

    timeout = so.subprocess.TimeoutExpired(
        cmd=["systemctl", "show", "agentix.service"],
        timeout=5,
    )

    with patch.object(so.shutil, "which", return_value="/usr/bin/systemctl"):
        with patch.object(so.subprocess, "run", side_effect=timeout):
            result = so.systemd_units(["agentix"])

    assert result is not None
    assert "agentix" in result
    assert "TimeoutExpired" in result["agentix"]["inspection_error"]


def test_summary_reports_per_unit_systemd_inspection_errors():
    samples = _synthetic(2)
    samples[1]["units"]["agentix"] = {
        "inspection_error": "systemd is unavailable",
        "returncode": 1,
    }

    report = so.summarize(samples)

    assert report["units"]["agentix"]["inspection_errors"] == 1
    assert any(
        "agentix" in anomaly and "systemd inspection failed" in anomaly
        for anomaly in report["anomalies"]
    )


def test_summary_reports_systemd_unavailable_but_not_intentionally_disabled():
    samples = _synthetic(2)

    for sample in samples:
        sample["units"] = None

    unavailable = so.summarize(samples)

    assert any(
        "systemd inspection unavailable" in anomaly
        for anomaly in unavailable["anomalies"]
    )

    disabled_samples = _synthetic(2)
    for sample in disabled_samples:
        sample.pop("units")

    disabled = so.summarize(disabled_samples)

    assert not any(
        "systemd inspection unavailable" in anomaly
        for anomaly in disabled["anomalies"]
    )


def _run_observer_timer_helper(tmp_path, enabled=None, systemctl_exit=0):
    import subprocess

    root = Path(__file__).resolve().parents[1]
    helper = root / "deploy/observer-timer.sh"

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log = tmp_path / "systemctl.log"

    stub = fake_bin / "systemctl"
    stub.write_text(
        '#!/bin/sh\n'
        'printf "%s\\n" "$*" >> "$SYSTEMCTL_LOG"\n'
        'exit "${SYSTEMCTL_EXIT:-0}"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
    env["SYSTEMCTL_LOG"] = str(log)
    env["SYSTEMCTL_EXIT"] = str(systemctl_exit)

    if enabled is None:
        env.pop("AGENTIX_OBSERVE_ENABLED", None)
    else:
        env["AGENTIX_OBSERVE_ENABLED"] = enabled

    result = subprocess.run(
        ["bash", str(helper)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    commands = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, commands


def test_observer_timer_false_disables_and_stops_existing_timer(tmp_path):
    result, commands = _run_observer_timer_helper(tmp_path, enabled="false")

    assert result.returncode == 0, result.stderr
    assert commands == ["disable --now agentix-observe.timer"]


def test_observer_timer_true_enables_and_starts_timer(tmp_path):
    result, commands = _run_observer_timer_helper(tmp_path, enabled="true")

    assert result.returncode == 0, result.stderr
    assert commands == ["enable --now agentix-observe.timer"]


def test_observer_timer_defaults_to_enabled(tmp_path):
    result, commands = _run_observer_timer_helper(tmp_path)

    assert result.returncode == 0, result.stderr
    assert commands == ["enable --now agentix-observe.timer"]


def test_observer_timer_propagates_systemctl_failure(tmp_path):
    result, commands = _run_observer_timer_helper(
        tmp_path,
        enabled="false",
        systemctl_exit=1,
    )

    assert result.returncode != 0
    assert commands == ["disable --now agentix-observe.timer"]


def test_setup_calls_observer_timer_helper_after_daemon_reload():
    root = Path(__file__).resolve().parents[1]
    setup = (root / "deploy/setup.sh").read_text(encoding="utf-8")

    reload_pos = setup.index("systemctl daemon-reload")
    helper_pos = setup.index('bash "$ROOT/deploy/observer-timer.sh"')

    assert reload_pos < helper_pos


def test_summary_flags_systemd_restart_even_if_service_is_active_again():
    samples = _synthetic(2)
    samples[0]["units"]["agentix"]["NRestarts"] = 0
    samples[1]["units"]["agentix"]["NRestarts"] = 1
    samples[2]["units"]["agentix"]["NRestarts"] = 1

    report = so.summarize(samples)

    assert report["units"]["agentix"]["restarts"] == 1
    assert report["units"]["agentix"]["samples_not_active"] == 0
    assert any(
        "agentix" in anomaly and "restarted" in anomaly.lower()
        for anomaly in report["anomalies"]
    )


def test_summary_flags_activation_change_without_restart_counter():
    samples = _synthetic(2)

    for sample in samples:
        sample["units"]["agentix"].pop("NRestarts", None)

    samples[0]["units"]["agentix"]["ActiveEnterTimestampMonotonic"] = 100
    samples[1]["units"]["agentix"]["ActiveEnterTimestampMonotonic"] = 200
    samples[2]["units"]["agentix"]["ActiveEnterTimestampMonotonic"] = 200

    report = so.summarize(samples)

    assert report["units"]["agentix"]["restarts"] is None
    assert report["units"]["agentix"]["start_changes"] == 1
    assert any(
        "agentix" in anomaly and "activation" in anomaly.lower()
        for anomaly in report["anomalies"]
    )


def test_summary_flags_firewall_controller_shedding_without_double_counting():
    samples = _synthetic(2)

    for sample in samples:
        sample["firewall"].update({
            "total_shed": 0,
            "queue_full": 0,
            "retry_expired": 0,
            "retry_queue_full": 0,
        })

    samples[1]["firewall"].update({
        "total_shed": 2,
        "queue_full": 1,
        "retry_expired": 1,
    })
    samples[2]["firewall"].update({
        "total_shed": 2,
        "queue_full": 1,
        "retry_expired": 1,
    })

    samples[1]["runtime"]["firewall_shed"] = 1
    samples[2]["runtime"]["firewall_shed"] = 1

    report = so.summarize(samples)

    assert report["firewall_delta"]["total_shed"] == 2
    assert report["firewall_delta"]["shed_reasons"] == {
        "queue_full": 1,
        "retry_expired": 1,
        "retry_queue_full": 0,
    }
    assert report["counters_delta"]["firewall_shed"] == 1
    assert any(
        "firewall controller shed increased by 2" in anomaly
        for anomaly in report["anomalies"]
    )
    assert not any(
        "increased by 3" in anomaly
        for anomaly in report["anomalies"]
    )


def test_summary_does_not_invent_firewall_total_for_legacy_samples():
    samples = _synthetic(2)

    for sample in samples:
        sample["firewall"] = {
            "queue_full": 0,
            "retry_expired": 0,
            "retry_queue_full": 0,
        }

    samples[1]["firewall"]["queue_full"] = 2
    samples[2]["firewall"]["queue_full"] = 2

    report = so.summarize(samples)

    assert report["firewall_delta"]["total_shed"] is None
    assert report["firewall_delta"]["shed_reasons"] == {
        "queue_full": 2,
        "retry_expired": 0,
        "retry_queue_full": 0,
    }
    assert not any(
        "firewall controller shed increased" in anomaly
        for anomaly in report["anomalies"]
    )


def test_summary_reports_mixed_agentix_versions():
    samples = _synthetic(2)
    samples[0]["runtime"]["agentix_version"] = "0.8.1"
    samples[1]["runtime"]["agentix_version"] = "0.8.2"
    samples[2]["runtime"]["agentix_version"] = "0.8.2"

    report = so.summarize(samples)

    assert report["agentix_versions"] == ["0.8.1", "0.8.2"]
    assert any(
        "mixed Agentix versions" in anomaly
        for anomaly in report["anomalies"]
    )


def test_summary_does_not_flag_stable_agentix_version():
    samples = _synthetic(2)

    for sample in samples:
        sample["runtime"]["agentix_version"] = "0.8.1"

    report = so.summarize(samples)

    assert report["agentix_versions"] == ["0.8.1"]
    assert not any(
        "mixed Agentix versions" in anomaly
        for anomaly in report["anomalies"]
    )
