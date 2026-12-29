from __future__ import annotations

import argparse
import ipaddress
import resource
import tempfile
import time
import tracemalloc
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentix.config import Config
from agentix.engine import AgentixEngine
from agentix.events import Event
from agentix.firewall import FirewallResult
from agentix.storage import Storage


class NullFirewall:
    def block_many(self, ips: list[str], timeout_seconds: int) -> FirewallResult:
        return FirewallResult(len(ips), len(ips), 0)


def make_cfg(db: Path, max_actors: int, enforcement: bool = False) -> Config:
    return Config(
        socket_path=Path("/tmp/agentix-bench.sock"), honey_critical_socket_path=Path("/tmp/agentix-bench-honey-critical.sock"),
        host_critical_socket_path=Path("/tmp/agentix-bench-host-critical.sock"), db_path=db, fingerprint_key_path=db.parent / "fingerprint.key", report_dir=db.parent / "reports",
        rolling_buffer_seconds=600, rolling_buffer_max_events=1000, max_ip_states=10000, max_persistent_actors=max(1000, max_actors), max_ghosts=100000, max_db_bytes=100 * 1024 * 1024,
        wal_soft_limit_bytes=8 * 1024 * 1024, checkpoint_interval_seconds=15, size_check_interval_seconds=5,
        observe_below=40, rate_limit_at=40, ban_at=80, honeypot_ban_at=100, temporary_ban_seconds=3600, max_active_bans=1000,
        enforcement_enabled=enforcement, decay_points_per_day=10, ssh_enabled=False, load_enabled=False, load_sample_seconds=15,
        allowlist_ips=("127.0.0.1",), allowlist_cidrs=("192.168.0.0/16",), refuse_reserved_addresses=True,
        ssh_failures_per_minute=5, ssh_state_max_ips=10000, ssh_emit_cooldown_seconds=60, scan_paths_in_window=20, scan_window_seconds=5, subnet_distinct_ips=10, subnet_window_seconds=600,
        honeypot_port=22222, honeypot_cooldown_seconds=60, honeypot_max_ips=10000,
        normal_queue_max_events=2048, honey_critical_queue_max_events=256, host_critical_queue_max_events=256, normal_per_ip_rate=32, honey_critical_per_ip_rate=12, host_critical_per_ip_rate=8, per_ip_queued_cap=32, socket_receive_buffer_bytes=262144,
        firewall_queue_max=512, firewall_batch_max_ips=16, firewall_batch_interval=0.25, firewall_batches_per_minute=60, firewall_max_retry_seconds=30,
        stats_flush_seconds=5, stats_flush_events=250, stats_ip_memory_max=4096,
        decay_mode="linear", half_life_seconds=86400.0,
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Agentix v0.8.3 bounded core benchmark")
    ap.add_argument("--actors", type=int, default=100_000)
    ap.add_argument("--events", type=int, default=100_000)
    ap.add_argument("--mode", choices=("health", "patterns"), default="patterns")
    ap.add_argument(
        "--trace-memory",
        action="store_true",
        help="enable tracemalloc (diagnostic only; materially slower on large runs)",
    )
    args = ap.parse_args()
    if args.actors < 1 or args.events < 1: raise SystemExit("actors and events must be positive")

    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "agentix.db"
        storage = Storage(db, fingerprint_key_path=Path(d) / "fingerprint.key", max_persistent_actors=args.actors, max_ghosts=min(100000, args.actors), max_db_bytes=100 * 1024 * 1024)
        now = time.time()
        storage.cx.execute("BEGIN")
        rows = [(str(ipaddress.ip_address(0x01000000 + i)), now, now, 0.0, 1, "fixture", "", 0, 0.0) for i in range(args.actors)]
        storage.cx.executemany("INSERT INTO actors(ip,first_seen,last_seen,score,attempt_count,last_pattern,last_action,pattern_mask,ban_until) VALUES(?,?,?,?,?,?,?,?,?)", rows)
        storage.cx.execute("COMMIT")
        storage._actor_count = args.actors
        storage.checkpoint_wal()

        engine = AgentixEngine(make_cfg(db, args.actors, False), storage, NullFirewall())
        if args.trace_memory:
            tracemalloc.start()
        start = time.perf_counter()
        for i in range(args.events):
            ip = str(ipaddress.ip_address(0x01000000 + (i % args.actors)))
            path = "/health" if args.mode == "health" else f"/api/v2/admin/config?x={i}"
            engine.process(Event(ts=now + (i / 1000000), source="honey_api", ip=ip, method="GET", path=path, hinted_pattern="admin_config_probe" if args.mode == "patterns" else ""))
        elapsed = time.perf_counter() - start
        if args.trace_memory:
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        else:
            current, peak = 0, 0
        rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
        engine.shutdown()
        storage.checkpoint_wal()
        print(f"mode={args.mode}")
        print(f"actors={args.actors} events={args.events}")
        print(f"elapsed_seconds={elapsed:.3f}")
        print(f"events_per_second={args.events / max(elapsed, 1e-9):.1f}")
        if args.trace_memory:
            print(f"python_heap_current_mb={current / 1024 / 1024:.1f}")
            print(f"python_heap_peak_mb={peak / 1024 / 1024:.1f}")
        else:
            print("python_heap_current_mb=disabled_without_trace_memory")
            print("python_heap_peak_mb=disabled_without_trace_memory")
        print(f"process_max_rss_mb={rss_mb:.1f}  # environment-dependent")
        print(f"db_bytes_after_checkpoint={db.stat().st_size}")
        print(f"actors_after={storage._actor_count}")
        storage.close()


if __name__ == "__main__":
    main()
