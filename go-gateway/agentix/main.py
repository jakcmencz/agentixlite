from __future__ import annotations

import argparse
import logging
import os
import signal
import threading

from .config import load_config
from .engine import AgentixEngine
from .sensors import LoadSensor, SshSensor, UnixEventEmitter
from .runtime import systemd_ready, systemd_status
from .storage import Storage
from .transport import EventReceiver


def configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s agentix %(levelname)s %(message)s")


def run(config_path: str = "/opt/agentix/config.toml") -> None:
    configure_logging()
    cfg = load_config(config_path)
    for path in (cfg.socket_path, cfg.honey_critical_socket_path, cfg.host_critical_socket_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    storage = Storage(
        cfg.db_path,
        fingerprint_key_path=cfg.fingerprint_key_path,
        max_persistent_actors=cfg.max_persistent_actors,
        max_ghosts=cfg.max_ghosts,
        max_db_bytes=cfg.max_db_bytes,
        wal_soft_limit_bytes=cfg.wal_soft_limit_bytes,
        checkpoint_interval_seconds=cfg.checkpoint_interval_seconds,
        size_check_interval_seconds=cfg.size_check_interval_seconds,
        wal_hard_limit_bytes=cfg.wal_hard_limit_bytes,
        checkpoint_max_backoff_seconds=cfg.checkpoint_max_backoff_seconds,
        checkpoint_pressure_retry_seconds=cfg.checkpoint_pressure_retry_seconds,
        wal_guard_interval_writes=cfg.wal_guard_interval_writes,
        ghost_ipv6_prefix_len=cfg.ghost_ipv6_prefix_len,
        ghost_min_score=cfg.ghost_min_score,
        ghost_min_attempts=cfg.ghost_min_attempts,
        ghost_admission_per_minute=cfg.ghost_admission_per_minute,
    )
    receiver = EventReceiver(
        str(cfg.socket_path), str(cfg.honey_critical_socket_path), str(cfg.host_critical_socket_path),
        normal_queue_max=cfg.normal_queue_max_events,
        honey_critical_queue_max=cfg.honey_critical_queue_max_events,
        host_critical_queue_max=cfg.host_critical_queue_max_events,
        normal_per_ip_rate=cfg.normal_per_ip_rate,
        honey_critical_per_ip_rate=cfg.honey_critical_per_ip_rate,
        host_critical_per_ip_rate=cfg.host_critical_per_ip_rate,
        per_ip_queued_cap=cfg.per_ip_queued_cap,
        state_max_ips=cfg.max_ip_states,
        receive_buffer_bytes=cfg.socket_receive_buffer_bytes,
        agent_sender_uid=os.getuid(),
        honey_sender_uid=cfg.honey_sender_uid,
    )
    storage.start_background_maintenance()
    engine = AgentixEngine(cfg, storage)
    stop_event = threading.Event()

    def stop(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    emitter = UnixEventEmitter(str(cfg.socket_path), str(cfg.honey_critical_socket_path), str(cfg.host_critical_socket_path))
    sensors = []
    try:
        # All startup steps stay inside the same cleanup boundary. A bind or
        # sensor startup failure must not leak the engine/firewall thread or
        # leave the SQLite connection open.
        receiver.start()
        if cfg.ssh_enabled:
            sensors.append(SshSensor(emitter, cfg.ssh_failures_per_minute, cfg.ssh_state_max_ips, cfg.ssh_emit_cooldown_seconds))
        if cfg.load_enabled:
            sensors.append(LoadSensor(emitter, cfg.load_sample_seconds))
        for sensor in sensors:
            sensor.start()
        systemd_ready()
        systemd_status("running")

        while not stop_event.is_set():
            if receiver.fatal_error:
                raise RuntimeError(f"event receiver failed: {receiver.fatal_error}")
            processed = 0
            for _ in range(32):
                event = receiver.get_host_critical_nowait()
                if event is None:
                    break
                engine.process_safely(event)
                processed += 1
            for _ in range(16):
                event = receiver.get_honey_critical_nowait()
                if event is None:
                    break
                engine.process_safely(event)
                processed += 1
            for _ in range(8):
                event = receiver.get_normal_nowait()
                if event is None:
                    break
                engine.process_safely(event)
                processed += 1

            markers = receiver.flood_markers()
            if markers:
                engine.process_flood_markers(markers[:64])
                engine.mark_load_shedding()

            engine.drain_firewall_results()
            engine.periodic_cleanup(receiver)
            if processed == 0:
                stop_event.wait(0.02)
    finally:
        for sensor in sensors:
            sensor.stop()
        for sensor in sensors:
            sensor.join(timeout=1)
        emitter.close()
        receiver.stop()
        engine.shutdown()
        storage.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Agentix Lite Sentinel")
    parser.add_argument("config", nargs="?", default="/opt/agentix/config.toml")
    run(parser.parse_args().config)
