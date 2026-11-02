import time
from pathlib import Path
from agentix.config import Config
from agentix.engine import AgentixEngine
from agentix.events import Event
from agentix.firewall import FirewallResult
from agentix.storage import Storage


class FakeFirewall:
    def __init__(self): self.batches=[]
    def block_many(self, ips, timeout_seconds):
        self.batches.append((list(ips), timeout_seconds))
        return FirewallResult(len(ips), len(ips), 0)


def cfg(db, enforcement=False):
    return Config(
        socket_path=Path(db).parent/'events.sock', honey_critical_socket_path=Path(db).parent/'hc.sock', host_critical_socket_path=Path(db).parent/'host.sock',
        db_path=Path(db), fingerprint_key_path=Path(str(db)+'.key'), report_dir=Path(db).parent/'reports',
        rolling_buffer_seconds=600, rolling_buffer_max_events=1000, max_ip_states=1000, max_persistent_actors=1000, max_ghosts=1000, max_db_bytes=10_000_000,
        wal_soft_limit_bytes=1_000_000, checkpoint_interval_seconds=1, size_check_interval_seconds=1,
        observe_below=40, rate_limit_at=40, ban_at=80, honeypot_ban_at=100, temporary_ban_seconds=60, max_active_bans=1000,
        enforcement_enabled=enforcement, decay_points_per_day=10, ssh_enabled=False, load_enabled=False, load_sample_seconds=15,
        allowlist_ips=('127.0.0.1',), allowlist_cidrs=('192.168.0.0/16',), refuse_reserved_addresses=True,
        ssh_failures_per_minute=5, ssh_state_max_ips=1000, ssh_emit_cooldown_seconds=60, scan_paths_in_window=20, scan_window_seconds=5,
        subnet_distinct_ips=10, subnet_window_seconds=600, honeypot_port=22222, honeypot_cooldown_seconds=60, honeypot_max_ips=1000,
        normal_queue_max_events=32, honey_critical_queue_max_events=16, host_critical_queue_max_events=8,
        normal_per_ip_rate=32, honey_critical_per_ip_rate=8, host_critical_per_ip_rate=8, per_ip_queued_cap=4, socket_receive_buffer_bytes=32768,
        firewall_queue_max=32, firewall_batch_max_ips=8, firewall_batch_interval=0.01, firewall_batches_per_minute=60, firewall_max_retry_seconds=5,
        stats_flush_seconds=1, stats_flush_events=10, stats_ip_memory_max=128,
    )


def make(tmp_path, enforcement=False):
    s=Storage(tmp_path/'db.sqlite', fingerprint_key_path=tmp_path/'key', max_persistent_actors=1000, max_ghosts=1000, max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    f=FakeFirewall(); e=AgentixEngine(cfg(tmp_path/'db.sqlite', enforcement),s,f); return s,f,e


def test_shadow_candidate(tmp_path):
    s,f,e=make(tmp_path,False)
    e.process(Event(1000,'honeypot_port','8.8.8.8',path='tcp/22222'))
    e.shutdown(); row=s.get_actor('8.8.8.8'); s.close()
    assert f.batches==[] and row['last_action']=='BAN_CANDIDATE'


def test_enforcement_is_async_and_batched(tmp_path):
    s,f,e=make(tmp_path,True)
    for i in range(3): e.process(Event(1000+i,'honeypot_port',f'8.8.8.{i+1}',path='tcp/22222'))
    end=time.time()+1
    while time.time()<end and sum(len(x[0]) for x in f.batches) < 3:
        time.sleep(0.01)
    e.shutdown(); s.close()
    assert sum(len(x[0]) for x in f.batches) == 3


def test_allowlist_not_banned(tmp_path):
    s,f,e=make(tmp_path,True)
    e.process(Event(1000,'honeypot_port','192.168.1.9',path='tcp/22222'))
    e.shutdown(); s.close(); assert f.batches==[]


def test_load_shedding_does_not_change_thresholds(tmp_path):
    s,f,e=make(tmp_path,False); e.mark_load_shedding(60)
    e.process(Event(1000,'honey_api','8.8.8.8',path='/search',hinted_pattern='sqli_probe'))
    row=s.get_actor('8.8.8.8'); e.shutdown(); s.close()
    assert row['score'] == 40
    assert row['last_action'] == 'RATE_LIMIT'


def test_firewall_queue_deduplicates(tmp_path):
    s,f,e=make(tmp_path,True)
    e.process(Event(1000,'honeypot_port','8.8.8.8',path='tcp/22222'))
    e.process(Event(1001,'honeypot_port','8.8.8.8',path='tcp/22222'))
    end=time.time()+1
    while time.time()<end and not f.batches: time.sleep(0.01)
    e.shutdown(); s.close(); assert sum(len(x[0]) for x in f.batches)==1


def test_v62_ipv6_ghost_reputation_is_capped_for_new_address(tmp_path):
    s, f, e = make(tmp_path, False)
    s.max_persistent_actors = 1
    try:
        e.process(Event(1000, 'honeypot_port', '2001:db8:1234:5678::1', path='tcp/22222'))
        e.process(Event(1001, 'honey_api', '1.1.1.1', path='/search', hinted_pattern='sqli_probe'))
        assert s.get_ghost('2001:db8:1234:5678::2') is not None

        e.process(Event(1002, 'honey_api', '2001:db8:1234:5678::2', path='/api/v2/admin/config', hinted_pattern='admin_config_probe'))
        row = s.get_actor('2001:db8:1234:5678::2')
        assert row is not None
        assert row['score'] == 50.0
        assert row['last_action'] == 'RATE_LIMIT'
        assert row['last_action'] != 'BAN_CANDIDATE'
    finally:
        e.shutdown()
        s.close()


def test_runtime_status_writer_records_shadow_enforcement_flag(tmp_path):
    from unittest.mock import patch

    with patch("agentix.engine.write_status") as writer:
        s, f, e = make(tmp_path, enforcement=False)
        try:
            e.write_runtime_status(force=True)
            payload = writer.call_args.args[1]
            assert payload["enforcement_enabled"] is False
        finally:
            e.shutdown()
            s.close()


def test_runtime_status_writer_records_enabled_enforcement_flag(tmp_path):
    from unittest.mock import patch

    with patch("agentix.engine.write_status") as writer:
        s, f, e = make(tmp_path, enforcement=True)
        try:
            e.write_runtime_status(force=True)
            payload = writer.call_args.args[1]
            assert payload["enforcement_enabled"] is True
        finally:
            e.shutdown()
            s.close()
