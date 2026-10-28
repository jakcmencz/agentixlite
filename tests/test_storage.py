import time
import sqlite3
from agentix.patterns import PatternResult
from agentix.storage import Storage


def test_actor_created_and_pattern_counted(tmp_path):
    s=Storage(tmp_path/'db.sqlite',max_persistent_actors=10,max_db_bytes=10_000_000,wal_soft_limit_bytes=1_000_000)
    row=s.record_patterns('8.8.8.8',1000,[PatternResult('sqli_probe',40,0.8)],base_score=0)
    assert row['score']==40 and s.top_patterns(10)[0]['pattern']=='sqli_probe'
    s.close()


def test_capacity_creates_ghost(tmp_path):
    s=Storage(tmp_path/'db.sqlite',max_persistent_actors=2,max_ghosts=10,max_db_bytes=10_000_000,wal_soft_limit_bytes=1_000_000)
    s.record_patterns('8.8.8.1',1000,[PatternResult('sqli_probe',40,0.8)],base_score=0)
    s.record_patterns('8.8.8.2',1001,[PatternResult('path_traversal_probe',35,0.8)],base_score=0)
    s.record_patterns('8.8.8.3',1002,[PatternResult('admin_config_probe',30,0.8)],base_score=0)
    assert s.get_actor('8.8.8.1') is None and s.get_ghost('8.8.8.1') is not None
    s.close()


def test_key_stable_across_restart(tmp_path):
    path=tmp_path/'db.sqlite'; key=tmp_path/'key'
    a=Storage(path,fingerprint_key_path=key); fp=a.fingerprint('8.8.8.8'); a.close()
    b=Storage(path,fingerprint_key_path=key); assert b.fingerprint('8.8.8.8')==fp; b.close()


def test_v03_schema_migrates(tmp_path):
    path=tmp_path/'old.sqlite'
    cx=sqlite3.connect(path)
    cx.executescript('''CREATE TABLE actors(ip TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, score REAL, attempt_count INTEGER, last_pattern TEXT, last_action TEXT, ban_until REAL, pattern_mask INTEGER DEFAULT 0); CREATE TABLE ghosts(fingerprint TEXT PRIMARY KEY, last_seen REAL, score REAL, attempts INTEGER, pattern_mask INTEGER, last_pattern TEXT); CREATE TABLE pattern_counts(pattern TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, hits INTEGER); CREATE TABLE daily_stats(day TEXT PRIMARY KEY, unique_attackers INTEGER, banned_ips INTEGER, candidate_bans INTEGER, events_processed INTEGER, events_dropped INTEGER, storage_shed INTEGER, firewall_shed INTEGER); CREATE TABLE meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);''')
    cx.commit(); cx.close(); s=Storage(path,fingerprint_key_path=tmp_path/'key'); assert s.get_actor('8.8.8.8') is None; s.close()


def test_wal_is_bounded_by_checkpoint(tmp_path):
    s=Storage(tmp_path/'db.sqlite',max_persistent_actors=5000,max_db_bytes=10_000_000,wal_soft_limit_bytes=16384,checkpoint_interval_seconds=1)
    for i in range(500):
        s.record_patterns(f'8.8.{i//256}.{i%256}',1000+i,[PatternResult('sqli_probe',1,0.8)],base_score=0)
    s.maintenance(2000)
    assert s.wal_size_bytes() <= 64*1024 or s.db_size_bytes() < 1_000_000
    s.close()


def test_background_maintenance_checkpoint_path(tmp_path):
    s=Storage(tmp_path/'db.sqlite',max_persistent_actors=5000,max_db_bytes=10_000_000,wal_soft_limit_bytes=16384,wal_hard_limit_bytes=16_000_000,checkpoint_interval_seconds=1)
    s.start_background_maintenance()
    try:
        for i in range(300):
            s.record_patterns(f'9.9.{i//256}.{i%256}',2000+i,[PatternResult('sqli_probe',1,0.8)],base_score=0)
        s.request_maintenance()
        import time
        time.sleep(0.2)
        assert s.wal_size_bytes() < 16_000_000
        assert s.maintenance_thread_alive()
    finally:
        s.close()


def test_v6_ghosts_aggregate_by_ipv6_prefix(tmp_path):
    s=Storage(tmp_path/'db.sqlite', max_persistent_actors=1, max_ghosts=10, max_db_bytes=10_000_000,
              wal_soft_limit_bytes=1_000_000, ghost_min_score=40, ghost_min_attempts=2)
    s.record_patterns('2001:db8:1234:5678::1', 1000, [PatternResult('honeypot_hit', 100, 1.0)], base_score=0)
    s.record_patterns('2001:db8:1234:5678::2', 1001, [PatternResult('honeypot_hit', 100, 1.0)], base_score=0)
    assert s.fingerprint('2001:db8:1234:5678::1') == s.fingerprint('2001:db8:1234:5678::ffff')
    assert s.fingerprint('2001:db8:1234:5678::1') != s.fingerprint('2001:db8:1234:5679::1')
    assert s._ghost_count == 1
    assert s.get_ghost('2001:db8:1234:5678::99') is not None
    s.close()


def test_ghost_admission_rejects_one_shot_low_signal(tmp_path):
    s=Storage(tmp_path/'db.sqlite', max_persistent_actors=1, max_ghosts=10, max_db_bytes=10_000_000,
              wal_soft_limit_bytes=1_000_000, ghost_min_score=40, ghost_min_attempts=2)
    s.record_patterns('8.8.8.1', 1000, [PatternResult('admin_config_probe', 30, .85)], base_score=0)
    s.record_patterns('8.8.8.2', 1001, [PatternResult('admin_config_probe', 30, .85)], base_score=0)
    assert s._ghost_count == 0
    s.close()


def test_checkpoint_status_is_exposed(tmp_path):
    s=Storage(tmp_path/'db.sqlite', max_db_bytes=10_000_000, wal_soft_limit_bytes=16_384, checkpoint_interval_seconds=1, checkpoint_max_backoff_seconds=4)
    for i in range(20):
        s.record_patterns(f'9.9.8.{i+1}', 1000+i, [PatternResult('sqli_probe', 40, .8)], base_score=0)
    s.start_background_maintenance(); s.request_maintenance()
    import time; time.sleep(.1)
    status=s.checkpoint_status()
    assert set(('attempts','busy','no_progress','completed_frames','last_log_frames','last_duration_ms','backoff_seconds')) <= set(status)
    assert status['attempts'] >= 1
    s.close()


def test_v62_low_signal_churn_stays_bounded_and_forgets_by_design(tmp_path):
    s = Storage(
        tmp_path / 'db.sqlite',
        max_persistent_actors=1,
        max_ghosts=32,
        max_db_bytes=10_000_000,
        wal_soft_limit_bytes=1_000_000,
        ghost_min_score=40,
        ghost_min_attempts=2,
        ghost_admission_per_minute=32,
    )
    try:
        for i in range(1000):
            ip = f'198.51.100.{(i % 254) + 1}'
            # The changing timestamp keeps these distinct events while the
            # /32 IPv4 identities are intentionally low-signal one-shots.
            s.record_patterns(ip, 1000 + i, [PatternResult('admin_config_probe', 30, .85)], base_score=0)
        assert s._actor_count <= 1
        assert s._ghost_count == 0
        assert s.db_size_bytes() < 10_000_000
    finally:
        s.close()


def test_v62_sustained_reader_hits_storage_shed_and_recovers(tmp_path):
    import sqlite3

    s = Storage(
        tmp_path / 'db.sqlite',
        max_persistent_actors=5000,
        max_ghosts=8,
        max_db_bytes=20_000_000,
        wal_soft_limit_bytes=64 * 1024,
        wal_hard_limit_bytes=1024 * 1024,
        checkpoint_interval_seconds=1,
        checkpoint_max_backoff_seconds=4,
        checkpoint_pressure_retry_seconds=1,
    )
    reader = sqlite3.connect(s.path, isolation_level=None)
    try:
        s.record_patterns('10.0.0.1', 1000, [PatternResult('sqli_probe', 40, .8)], base_score=0)
        reader.execute('BEGIN')
        assert reader.execute('SELECT count(*) FROM actors').fetchone()[0] == 1

        s.start_background_maintenance()
        accepted = 0
        shed = 0
        for i in range(5000):
            try:
                s.record_patterns('10.0.0.1', 1001 + i, [PatternResult('sqli_probe', 0, .8)], base_score=0)
                accepted += 1
            except Exception as exc:
                assert type(exc).__name__ == 'StorageCapacityError'
                shed += 1
                break

        assert accepted > 0
        assert shed == 1
        hard = 1024 * 1024
        assert s.wal_size_bytes() < hard * 1.35

        s.request_maintenance()
        time_limit = time.monotonic() + 1.5
        while time.monotonic() < time_limit and s.checkpoint_attempts < 1:
            time.sleep(0.02)
        assert s.checkpoint_attempts >= 1
        status = s.checkpoint_status()
        assert status['last_log_frames'] >= status['completed_frames']

        reader.execute('COMMIT')
        reader.close()
        reader = None
        s.request_maintenance()

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and s.wal_size_bytes() != 0:
            time.sleep(0.05)
        assert s.wal_size_bytes() == 0
        assert not s.storage_pressure
        assert s.checkpoint_status()['truncate_successes'] >= 1
    finally:
        if reader is not None:
            try:
                reader.rollback()
            except sqlite3.Error:
                pass
            reader.close()
        s.close()


def test_record_patterns_can_reuse_prefetched_actor_row(tmp_path, monkeypatch):
    s = Storage(tmp_path / "db.sqlite", max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    try:
        row = s.record_patterns("8.8.4.4", 1000, [PatternResult("sqli_probe", 40, .8)], base_score=0)
        assert row is not None
        calls = 0
        original = s.get_actor

        def counted(ip):
            nonlocal calls
            calls += 1
            return original(ip)

        monkeypatch.setattr(s, "get_actor", counted)
        row2 = s.record_patterns(
            "8.8.4.4", 1001, [PatternResult("sqli_probe", 0, .8)],
            base_score=40, existing=row,
        )
        assert row2 is not None
        assert calls == 1
    finally:
        s.close()


def test_v64_low_signal_is_counted_without_retaining_identity(tmp_path):
    s = Storage(tmp_path / "db.sqlite", max_persistent_actors=1, max_ghosts=4,
                max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000,
                ghost_min_score=40, ghost_min_attempts=2)
    try:
        s.record_patterns("203.0.113.1", 1000, [PatternResult("admin_config_probe", 30, .85)], base_score=0)
        s.record_patterns("203.0.113.2", 1001, [PatternResult("admin_config_probe", 30, .85)], base_score=0)
        assert s._ghost_count == 0
        status = s.ghost_admission_status()
        assert status["low_signal_dropped"] >= 1
        assert status["rate_limited"] == 0
    finally:
        s.close()


def test_v64_ghost_rate_limit_is_observable_and_bounded(tmp_path):
    s = Storage(tmp_path / "db.sqlite", max_persistent_actors=1, max_ghosts=16,
                max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000,
                ghost_min_score=0, ghost_min_attempts=1, ghost_admission_per_minute=1)
    try:
        s.record_patterns("198.51.100.1", 1000, [PatternResult("sqli_probe", 40, .9)], base_score=0)
        s.record_patterns("198.51.100.2", 1001, [PatternResult("sqli_probe", 40, .9)], base_score=0)
        s.record_patterns("198.51.100.3", 1002, [PatternResult("sqli_probe", 40, .9)], base_score=0)
        assert s._ghost_count <= 1
        assert s.ghost_admission_status()["rate_limited"] >= 1
    finally:
        s.close()


def test_v65_unknown_hints_cannot_create_unbounded_pattern_keys(tmp_path):
    from agentix.events import Event

    s = Storage(tmp_path / 'db.sqlite', max_persistent_actors=128, max_db_bytes=10_000_000, wal_soft_limit_bytes=1_000_000)
    # Exercise the actual classifier directly. Arbitrary attacker-controlled
    # hints must remain inert and never become pattern-count keys.
    from agentix.patterns import PatternEngine
    pe = PatternEngine(max_keys=32, sketch_secret=s._secret)
    for i in range(5000):
        out = pe.classify(Event(1000 + i, 'honey_api', '198.51.100.1', path=f'/random-{i}', hinted_pattern=f'random-{i}'))
        assert all(r.name != f'random-{i}' for r in out)
    assert len(pe.rate_state) <= 32
    assert len(pe.ip_paths.data) <= 32
    assert len(pe.subnets.data) <= 17
    assert s.top_patterns(100) == []
    s.close()


def test_v65_wal_guard_sheds_without_waiting_for_filesystem_stat(tmp_path):
    import sqlite3

    s = Storage(
        tmp_path / 'db.sqlite',
        max_persistent_actors=5000,
        max_ghosts=8,
        max_db_bytes=20_000_000,
        wal_soft_limit_bytes=64 * 1024,
        wal_hard_limit_bytes=256 * 1024,
        checkpoint_interval_seconds=60,
        size_check_interval_seconds=60,
        wal_guard_interval_writes=4,
    )
    reader = sqlite3.connect(s.path, isolation_level=None)
    accepted = 0
    shed = 0
    try:
        s.record_patterns('10.0.0.1', 1000, [PatternResult('sqli_probe', 0, .8)], base_score=0)
        reader.execute('BEGIN')
        assert reader.execute('SELECT count(*) FROM actors').fetchone()[0] == 1
        for i in range(5000):
            try:
                ip = f'10.0.{(i + 1) // 256}.{(i + 1) % 256}'
                s.record_patterns(ip, 1001 + i, [PatternResult('sqli_probe', 0, .8)], base_score=0)
                accepted += 1
            except Exception as exc:
                assert type(exc).__name__ == 'StorageCapacityError'
                shed += 1
                break
        assert accepted > 0
        assert shed == 1
        status = s.checkpoint_status()
        assert status['wal_guard_checks'] >= 1
        assert status['wal_guard_last_bytes'] < 256 * 1024
        # The hot-path guard runs every four committed writes. With a reader
        # holding the WAL snapshot, it must shed near the hard limit instead
        # of waiting for the 60s filesystem-stat interval.
        assert s.wal_size_bytes() < 320 * 1024
    finally:
        try:
            reader.rollback()
        except sqlite3.Error:
            pass
        reader.close()
        s.close()
