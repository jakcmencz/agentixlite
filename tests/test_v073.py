import os
import socket
import subprocess
import time
from pathlib import Path

import pytest

from agentix.events import Event
from agentix.firewall import FirewallResult, NftFirewall
from agentix.transport import EventReceiver


def _receiver(tmp_path, **kwargs):
    return EventReceiver(
        str(tmp_path / "normal.sock"),
        str(tmp_path / "honey.sock"),
        str(tmp_path / "host.sock"),
        state_max_ips=100,
        agent_sender_uid=os.getuid(),
        honey_sender_uid=os.getuid(),
        **kwargs,
    )


def _event(ip="8.8.8.8"):
    return Event(time.time(), "honey_api", ip, path="/test")


def test_socket_cleanup_preserves_unrelated_file_on_partial_start(tmp_path):
    p = tmp_path / "normal.sock"
    p.write_text("keep", encoding="utf-8")
    r = _receiver(tmp_path)
    try:
        with pytest.raises(RuntimeError):
            r.start()
    finally:
        r.stop()
    assert p.read_text(encoding="utf-8") == "keep"


def test_socket_cleanup_does_not_delete_replacement_file(tmp_path):
    r = _receiver(tmp_path)
    r.start()
    target = tmp_path / "normal.sock"
    target.unlink()
    target.write_text("replacement", encoding="utf-8")
    r.stop()
    r.stop()
    assert target.read_text(encoding="utf-8") == "replacement"


def test_active_socket_is_not_removed(tmp_path):
    target = tmp_path / "normal.sock"
    other = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    other.bind(str(target))
    try:
        r = _receiver(tmp_path)
        with pytest.raises(RuntimeError, match="already active"):
            r.start()
        r.stop()
        assert target.exists()
    finally:
        other.close()
        target.unlink(missing_ok=True)


def test_transport_rate_window_uses_monotonic_not_event_timestamp(tmp_path, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr("agentix.transport.time.monotonic", lambda: clock[0])
    r = _receiver(tmp_path, normal_queue_max=8, normal_per_ip_rate=1, per_ip_queued_cap=8)
    assert r.normal.admit(_event())
    # A forged future event timestamp must not reset receiver-local admission.
    forged = Event(time.time() + 10_000_000, "honey_api", "8.8.8.8", path="/test")
    assert r.normal.admit(forged) is False
    assert r.stats is not None


def test_global_queue_drop_has_no_flood_marker(tmp_path):
    r = _receiver(tmp_path, normal_queue_max=2, normal_per_ip_rate=100, per_ip_queued_cap=2)
    for ip in ("8.8.8.1", "8.8.8.2"):
        assert r.normal.admit(_event(ip))
    assert r.normal.admit(_event("8.8.8.3")) is False
    assert r.normal.ip_state["8.8.8.3"].dropped == 1


def test_firewall_result_reports_exact_success_ips(monkeypatch):
    import agentix.firewall as mod
    class P:
        def __init__(self, returncode, stderr=""):
            self.returncode = returncode
            self.stderr = stderr
    calls = []
    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs.get("input", "")))
        if cmd[:3] == [mod.NFT_BIN, "-f", "-"]:
            if len(calls) == 1:
                return P(1, "Error: File exists")
            return P(0, "")
        ip = cmd[7]
        return P(0 if ip == "8.8.8.8" else 1, "" if ip == "8.8.8.8" else "No such element")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    result = NftFirewall().block_many(["8.8.8.8", "1.1.1.1"], 60)
    assert result.successful_ips == ("8.8.8.8", "1.1.1.1")
    assert result.succeeded == 2
    assert len(calls) == 5
    assert "delete element" in calls[3][1]


def test_firewall_completion_mailbox_waits_instead_of_dropping(tmp_path):
    from agentix.engine import _BoundedFirewallResults, _FirewallRequest
    import threading
    box = _BoundedFirewallResults(1)
    now = time.time()
    req1 = _FirewallRequest("8.8.8.1", 100, "x", 60, now)
    req2 = _FirewallRequest("8.8.8.2", 100, "x", 60, now)
    assert box.put((req1, True, ""))
    done = threading.Event()
    def worker():
        assert box.put((req2, True, ""))
        done.set()
    t = threading.Thread(target=worker)
    t.start()
    time.sleep(0.05)
    assert not done.is_set()
    assert box.get_nowait()[0].ip == "8.8.8.1"
    t.join(1)
    assert done.is_set()
    assert box.get_nowait()[0].ip == "8.8.8.2"


def test_result_queue_capacity_is_represented_in_default_config():
    from agentix.config import load_config
    cfg = load_config(Path(__file__).resolve().parents[1] / "config.toml")
    assert cfg.firewall_result_queue_max >= cfg.firewall_queue_max + cfg.firewall_batch_max_ips


def test_setup_contains_tools_and_runtime_wrapper():
    text = (Path(__file__).resolve().parents[1] / "deploy/setup.sh").read_text(encoding="utf-8")
    assert '"$ROOT/tools"' in text
    assert 'exec /opt/agentix/.venv/bin/python -m agentix.cli "$@"' in text


def test_nft_service_uses_script_without_shell_quoting_fragility():
    unit = (Path(__file__).resolve().parents[1] / "systemd/agentix-nft.service").read_text(encoding="utf-8")
    script = Path(__file__).resolve().parents[1] / "tools/nft-preflight.sh"
    assert "ExecStart=/bin/sh /opt/agentix/tools/nft-preflight.sh" in unit
    preflight = script.read_text(encoding="utf-8")
    helper = (script.parent / "nft-reconcile.sh").read_text(encoding="utf-8")

    assert 'exec /bin/bash "$SCRIPT_DIR/nft-reconcile.sh" /etc/agentix/agentix.nft' in preflight
    assert '"$NFT" -c -f "$batch"' in helper


def test_honeypot_service_uses_shared_config():
    text = (Path(__file__).resolve().parents[1] / "systemd/agentix-honeypot-port.service").read_text(encoding="utf-8")
    assert "--config /opt/agentix/config.toml" in text


def test_honeypot_ipv4_mapped_normalization():
    from agentix.honeypot_port import ipaddress
    a = ipaddress.ip_address("::ffff:192.0.2.1")
    assert str(a.ipv4_mapped or a) == "192.0.2.1"


def test_prune_old_removes_only_bounded_selected_actors(tmp_path):
    from agentix.storage import Storage
    db = tmp_path / "agentix.db"
    store = Storage(db, max_db_bytes=32 * 1024 * 1024)
    try:
        old = time.time() - 200 * 86400
        for i in range(503):
            store.cx.execute(
                "INSERT INTO actors(ip, first_seen, last_seen, score, ban_until, pattern_mask) VALUES(?,?,?,?,?,?)",
                (f"10.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}", old - i, old - i, 1.0, 0.0, 0),
            )
        # Add a recent actor that must never be pruned.
        store.cx.execute(
            "INSERT INTO actors(ip, first_seen, last_seen, score, ban_until, pattern_mask) VALUES(?,?,?,?,?,?)",
            ("198.51.100.10", time.time(), time.time(), 1.0, 0.0, 0),
        )
        store._actor_count = int(store.cx.execute("SELECT COUNT(*) FROM actors").fetchone()[0])
        store.prune_old(actor_days=90, ghost_days=180)
        count = int(store.cx.execute("SELECT COUNT(*) FROM actors").fetchone()[0])
        assert count == 4
        assert store.cx.execute("SELECT 1 FROM actors WHERE ip='198.51.100.10'").fetchone() is not None
    finally:
        store.close()


def test_shutdown_flushes_firewall_completion_stats_after_actuator_stop(tmp_path):
    from agentix.engine import AgentixEngine
    from agentix.storage import Storage

    class FakeFirewall:
        def block_many(self, ips, timeout_seconds):
            return FirewallResult(len(ips), len(ips), 0, tuple(ips))

    class Cfg:
        rolling_buffer_max_events = 64
        rolling_buffer_seconds = 300
        scan_paths_in_window = 2
        scan_window_seconds = 60
        subnet_distinct_ips = 5
        subnet_window_seconds = 60
        max_ip_states = 100
        observe_below = 20
        rate_limit_at = 40
        ban_at = 100
        honeypot_ban_at = 100
        decay_points_per_day = 10
        temporary_ban_seconds = 60
        allowlist_ips = set()
        allowlist_cidrs = []
        refuse_reserved_addresses = False
        decay_mode = "linear"
        half_life_seconds = 86400.0
        firewall_result_queue_max = 8
        firewall_queue_max = 4
        firewall_batch_max_ips = 2
        firewall_batch_interval = 0.01
        firewall_batches_per_minute = 60
        firewall_max_retry_seconds = 30
        stats_ip_memory_max = 100
        runtime_status_path = tmp_path / "status.json"
        stats_flush_seconds = 3600
        stats_flush_events = 1000
        enforcement_enabled = False

        def __getattr__(self, name):
            raise AttributeError(name)

    store = Storage(tmp_path / "agentix.db", max_db_bytes=32 * 1024 * 1024)
    engine = AgentixEngine(Cfg(), store, firewall=FakeFirewall())
    try:
        from agentix.engine import _FirewallRequest
        assert engine.firewall_controller.submit(_FirewallRequest("8.8.8.8", 100, "test", 60, time.time())) == "QUEUED"
        time.sleep(0.08)
        engine.shutdown()
        row = store.cx.execute(
            "SELECT banned_ips FROM daily_stats ORDER BY day DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        assert int(row[0]) >= 1
    finally:
        store.close()
