
from pathlib import Path
import threading
import pytest
import os
import socket
import sqlite3
import time

from agentix.engine import AgentixEngine
from agentix.events import Event
from agentix.patterns import PatternResult
from agentix.firewall import FirewallResult
from agentix.runtime import read_status, runtime_state
from agentix.storage import Storage, StorageCapacityError
from agentix.transport import EventReceiver


def _engine_cfg(tmp_path, **overrides):
    from agentix.config import Config
    values = dict(
        socket_path=tmp_path/'events.sock', honey_critical_socket_path=tmp_path/'hc.sock', host_critical_socket_path=tmp_path/'host.sock',
        db_path=tmp_path/'db.sqlite', fingerprint_key_path=tmp_path/'key', report_dir=tmp_path/'reports',
        rolling_buffer_seconds=600, rolling_buffer_max_events=1000, max_ip_states=1000, max_persistent_actors=1000, max_ghosts=1000, max_db_bytes=10_000_000,
        wal_soft_limit_bytes=1_000_000, checkpoint_interval_seconds=1, size_check_interval_seconds=1,
        observe_below=40, rate_limit_at=40, ban_at=80, honeypot_ban_at=100, temporary_ban_seconds=60, max_active_bans=1000,
        enforcement_enabled=False, decay_points_per_day=10, ssh_enabled=False, load_enabled=False, load_sample_seconds=15,
        allowlist_ips=('127.0.0.1',), allowlist_cidrs=('192.168.0.0/16',), refuse_reserved_addresses=True,
        ssh_failures_per_minute=5, ssh_state_max_ips=1000, ssh_emit_cooldown_seconds=60, scan_paths_in_window=20, scan_window_seconds=5,
        subnet_distinct_ips=10, subnet_window_seconds=600, honeypot_port=22222, honeypot_cooldown_seconds=60, honeypot_max_ips=1000,
        normal_queue_max_events=32, honey_critical_queue_max_events=16, host_critical_queue_max_events=8,
        normal_per_ip_rate=32, honey_critical_per_ip_rate=8, host_critical_per_ip_rate=8, per_ip_queued_cap=4, socket_receive_buffer_bytes=32768,
        firewall_queue_max=32, firewall_batch_max_ips=8, firewall_batch_interval=.01, firewall_batches_per_minute=60, firewall_max_retry_seconds=5,
        stats_flush_seconds=1, stats_flush_events=10, stats_ip_memory_max=128, runtime_status_path=tmp_path/'status.json', honey_sender_uid=os.getuid(),
    )
    values.update(overrides)
    return Config(**values)


class _FakeFirewall:
    def __init__(self):
        self.batches = []
    def block_many(self, ips, timeout_seconds):
        self.batches.append((list(ips), timeout_seconds))
        return FirewallResult(len(ips), len(ips), 0)


def test_v072_transport_marker_is_internal_and_cannot_crash_engine(tmp_path):
    cfg = _engine_cfg(tmp_path)
    storage = Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    engine = AgentixEngine(cfg, storage, _FakeFirewall())
    try:
        marker = Event(time.time(), 'transport', '8.8.8.8', hinted_pattern='telemetry_flood', trusted_internal=True)
        assert engine.process_safely(marker)
        row = storage.get_actor('8.8.8.8')
        assert row is not None
        assert row['last_pattern'] == 'telemetry_flood'
    finally:
        engine.shutdown()
        storage.close()
    with pytest.raises(ValueError):
        marker.to_json()


def test_v072_system_load_is_operational_only(tmp_path):
    cfg = _engine_cfg(tmp_path)
    storage = Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    engine = AgentixEngine(cfg, storage, _FakeFirewall())
    try:
        assert engine.process_safely(Event(time.time(), 'system_load', '127.0.0.1', hinted_pattern='load_high'))
        assert storage.get_actor('127.0.0.1') is None
        assert engine.load_high_events == 1
    finally:
        engine.shutdown()
        storage.close()


def test_v072_successful_ssh_login_does_not_score_as_bruteforce(tmp_path):
    from agentix.patterns import PatternEngine
    event = Event(time.time(), 'ssh', '8.8.8.8', hinted_pattern='ssh_login_success')
    assert PatternEngine().classify(event) == []


def test_v072_peer_credentials_reject_wrong_sender_uid(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    wrong_uid = 1 if os.getuid() != 1 else 2
    receiver = EventReceiver(n, h, c, state_max_ips=100, honey_sender_uid=wrong_uid)
    receiver.start()
    try:
        deadline = time.time() + 1
        while time.time() < deadline and not os.path.exists(h):
            time.sleep(.01)
        assert os.path.exists(h)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(Event(time.time(), 'honey_api', '8.8.8.8', path='/debug/env').to_json().encode(), h)
        deadline = time.time() + 1
        while time.time() < deadline and receiver.stats.invalid < 1:
            time.sleep(.01)
        assert receiver.stats.credential_rejected >= 1
        assert receiver.honey_critical.qsize() == 0
        assert receiver.listeners_alive
    finally:
        receiver.stop()


def test_v072_socket_end_to_end_accepts_configured_sender(tmp_path):
    uid = os.getuid()
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    receiver = EventReceiver(n, h, c, state_max_ips=100, agent_sender_uid=uid, honey_sender_uid=uid)
    receiver.start()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(Event(time.time(), 'honey_api', '8.8.8.8', path='/api/v2/admin/config').to_json().encode(), h)
        deadline = time.time() + 1
        while time.time() < deadline and receiver.honey_critical.qsize() < 1:
            time.sleep(.01)
        event = receiver.get_honey_critical_nowait()
        assert event is not None
        assert event.source == 'honey_api'
        assert receiver.fatal_error is None
    finally:
        receiver.stop()


def test_v072_all_storage_writes_share_global_guard(tmp_path):
    db = tmp_path/'db.sqlite'
    s = Storage(db, max_persistent_actors=32, max_db_bytes=2_000_000, wal_soft_limit_bytes=64*1024,
                wal_hard_limit_bytes=256*1024, wal_guard_interval_writes=1, size_check_interval_seconds=60)
    try:
        s.record_patterns('8.8.8.8', time.time(), [PatternResult('sqli_probe', 40, .8)], base_score=0)
        before_size = s._writes_since_size_check
        before_checks = s.checkpoint_status()['wal_guard_checks']
        s.set_action('8.8.8.8', 'RATE_LIMIT')
        assert s._writes_since_size_check == before_size + 1
        s.update_daily(day='2099-01-01', events_processed=1)
        assert s._writes_since_size_check == before_size + 2
        assert s.checkpoint_status()['wal_guard_checks'] >= before_checks + 2
    finally:
        s.close()


class _SlowFirewall(_FakeFirewall):
    def __init__(self, started: threading.Event):
        super().__init__()
        self.started = started

    def block_many(self, ips, timeout_seconds):
        self.started.set()
        time.sleep(0.15)
        return FirewallResult(len(ips), len(ips), 0)


def test_v072_max_active_bans_includes_pending_and_inflight(tmp_path):
    cfg = _engine_cfg(tmp_path, enforcement_enabled=True, max_active_bans=2,
                      firewall_queue_max=8, firewall_batch_interval=10)
    storage = Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    engine = AgentixEngine(cfg, storage, _FakeFirewall())
    try:
        for i in range(2):
            engine.process(Event(1000 + i, 'honeypot_port', f'8.8.8.{i+1}', path='tcp/22222'))
        assert engine.firewall_controller.outstanding_count() == 2
        engine.process(Event(1003, 'honeypot_port', '8.8.8.3', path='tcp/22222'))
        row = storage.get_actor('8.8.8.3')
        assert row is not None
        assert row['last_action'] == 'BAN_CAP_REACHED'
        assert engine.firewall_controller.outstanding_count() == 2
    finally:
        engine.shutdown()
        storage.close()


def test_v072_event_receiver_start_failure_does_not_delete_unrelated_file(tmp_path):
    n = tmp_path/'normal.sock'
    h = tmp_path/'h.sock'
    c = tmp_path/'c.sock'
    n.write_text('do not delete', encoding='utf-8')
    receiver = EventReceiver(str(n), str(h), str(c), state_max_ips=10,
                             agent_sender_uid=os.getuid(), honey_sender_uid=os.getuid())
    with pytest.raises(RuntimeError):
        receiver.start()
    assert n.read_text(encoding='utf-8') == 'do not delete'
    assert not h.exists()
    assert not c.exists()


def test_v072_report_uses_daemon_runtime_and_bumps_schema(tmp_path):
    import json
    from agentix.report import write_report
    source = Path(__file__).resolve().parents[1] / 'config.toml'
    cfg_text = source.read_text(encoding='utf-8')
    replacements = {
        '/run/agentix/honey/events.sock': str(tmp_path/'honey'/'events.sock'),
        '/run/agentix/honey/critical.sock': str(tmp_path/'honey'/'critical.sock'),
        '/run/agentix/host/critical.sock': str(tmp_path/'host'/'critical.sock'),
        '/run/agentix/status.json': str(tmp_path/'status.json'),
        '/var/lib/agentix/agentix.db': str(tmp_path/'db.sqlite'),
        '/var/lib/agentix/fingerprint.key': str(tmp_path/'key'),
        '/var/lib/agentix/reports': str(tmp_path/'reports'),
    }
    for old, new in replacements.items():
        cfg_text = cfg_text.replace(old, new)
    cfg_path = tmp_path/'config.toml'
    cfg_path.write_text(cfg_text, encoding='utf-8')
    cfg = _engine_cfg(tmp_path)
    storage = Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000,
                      ghost_admission_per_minute=3)
    engine = AgentixEngine(cfg, storage, _FakeFirewall())
    try:
        storage.ghost_low_signal_dropped = 7
        engine.write_runtime_status(state='running', force=True)
    finally:
        engine.shutdown()
        storage.close()
    out = write_report(str(cfg_path))
    report = json.loads(out.read_text(encoding='utf-8'))
    assert report['schema_version'] == 4
    assert report['runtime']['pid'] > 0
    assert 'ghost_admission' in report['runtime']
    assert 'ingress' in report['runtime'] or report['runtime'].get('ingress') is None


def test_v072_sanitized_malformed_ssh_ip_does_not_escape_sensor_loop(monkeypatch):
    from agentix.sensors import SshSensor

    class _Stdout:
        def __iter__(self):
            yield 'Failed password for invalid from definitely-not-an-ip\n'
            yield 'Accepted publickey for user from also-not-an-ip\n'
        def close(self):
            pass

    class _Proc:
        def __init__(self):
            self.stdout = _Stdout()
        def terminate(self):
            pass
        def wait(self, timeout=1):
            return 0
        def kill(self):
            pass

    class _Emitter:
        def __init__(self): self.events=[]
        def send(self, event, lane='normal'):
            self.events.append((event, lane))
            return True

    emitter = _Emitter()
    sensor = SshSensor(emitter, failures_per_minute=2, max_ips=10, emit_cooldown_seconds=60)
    proc = _Proc()
    monkeypatch.setattr(sensor, '_start', lambda: proc)
    sensor.stop_event.set()
    sensor.run()
    assert emitter.events == []


def test_v072_systemd_watchdog_protocol(monkeypatch, tmp_path):
    import socket as _socket
    from agentix.runtime import systemd_ready, systemd_watchdog
    sock_path = str(tmp_path/'notify.sock')
    server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_DGRAM)
    server.bind(sock_path)
    try:
        monkeypatch.setenv('NOTIFY_SOCKET', sock_path)
        monkeypatch.setenv('WATCHDOG_USEC', '30000000')
        assert systemd_ready()
        assert server.recv(256) == b'READY=1\nSTATUS=Agentix ready'
        assert systemd_watchdog()
        assert server.recv(256) == b'WATCHDOG=1'
    finally:
        server.close()


def test_v072_compose_mounts_only_honey_socket_directory(tmp_path):
    compose = (Path(__file__).resolve().parents[1] / 'docker-compose.yml').read_text(encoding='utf-8')
    assert 'source: /run/agentix/honey' in compose
    assert 'source: /run/agentix/host' not in compose
    assert 'AGENTIX_HOST_CRITICAL_SOCKET' not in compose



def test_v072_stats_snapshot_supports_slots_dataclass(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    receiver = EventReceiver(n, h, c, state_max_ips=10, agent_sender_uid=os.getuid(), honey_sender_uid=os.getuid())
    snapshot = receiver.stats_snapshot()
    assert snapshot['received'] == 0
    assert set(snapshot) >= {'received', 'queued', 'queue_dropped', 'credential_rejected', 'listener_errors'}


def test_v072_systemd_unit_uses_notify_and_watchdog(tmp_path):
    unit = (Path(__file__).resolve().parents[1] / 'systemd' / 'agentix.service').read_text(encoding='utf-8')
    assert 'Type=notify' in unit
    assert 'NotifyAccess=main' in unit
    assert 'WatchdogSec=30s' in unit
    assert 'TimeoutStartSec=30s' in unit



def test_v072_unexpected_processing_failure_is_contained(tmp_path):
    cfg = _engine_cfg(tmp_path)
    storage = Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    engine = AgentixEngine(cfg, storage, _FakeFirewall())
    original = engine.patterns.classify
    engine.patterns.classify = lambda event: (_ for _ in ()).throw(RuntimeError('synthetic'))
    try:
        assert engine.process_safely(Event(time.time(), 'honey_api', '8.8.8.8', path='/ok')) is False
        assert engine.processing_errors == 1
    finally:
        engine.patterns.classify = original
        engine.shutdown()
        storage.close()



def test_v072_main_source_keeps_receiver_start_inside_cleanup_boundary():
    source = (Path(__file__).resolve().parents[1] / 'agentix' / 'main.py').read_text(encoding='utf-8')
    try_block = source.index('    try:\n', source.index('emitter = UnixEventEmitter'))
    receiver_start = source.index('        receiver.start()', try_block)
    finally_block = source.index('    finally:\n', try_block)
    assert try_block < receiver_start < finally_block
