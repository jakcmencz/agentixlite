from __future__ import annotations

from collections import OrderedDict
import ipaddress
import argparse
import socket
import time

from .config import load_config

from .events import Event
from .sensors import UnixEventEmitter


def serve(host: str = "::", port: int = 22222, normal_socket_path: str = "/run/agentix/events.sock",
          honey_critical_socket_path: str = "/run/agentix/honey-critical.sock",
          host_critical_socket_path: str = "/run/agentix/host-critical.sock",
          cooldown_seconds: int = 60, max_ips: int = 10000) -> None:
    emitter = UnixEventEmitter(normal_socket_path, honey_critical_socket_path, host_critical_socket_path)
    last_emit: OrderedDict[str, float] = OrderedDict()

    def maybe_emit(ip_text: str) -> None:
        address = ipaddress.ip_address(ip_text)
        if isinstance(address, ipaddress.IPv6Address):
            address = address.ipv4_mapped or address
        ip = str(address)
        now = time.time()
        previous = last_emit.get(ip)
        if previous is not None and now - previous < cooldown_seconds:
            return
        last_emit[ip] = now
        last_emit.move_to_end(ip)
        while len(last_emit) > max_ips:
            last_emit.popitem(last=False)
        emitter.send(Event(ts=now, source="honeypot_port", ip=ip, path=f"tcp/{port}"), lane="host_critical")

    def loop(family: int, bind_host: str) -> None:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            if family == socket.AF_INET6:
                try:
                    srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
            srv.bind((bind_host, port))
            srv.listen(128)
            while True:
                conn, addr = srv.accept()
                try:
                    maybe_emit(addr[0])
                finally:
                    conn.close()
        finally:
            srv.close()

    try:
        loop(socket.AF_INET6, host)
    except OSError:
        loop(socket.AF_INET, "0.0.0.0")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Agentix TCP honeypot sensor")
    parser.add_argument("--config", default="/opt/agentix/config.toml")
    parser.add_argument("--host", default="::")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    serve(
        host=args.host,
        port=cfg.honeypot_port,
        normal_socket_path=str(cfg.socket_path),
        honey_critical_socket_path=str(cfg.honey_critical_socket_path),
        host_critical_socket_path=str(cfg.host_critical_socket_path),
        cooldown_seconds=cfg.honeypot_cooldown_seconds,
        max_ips=cfg.honeypot_max_ips,
    )


if __name__ == "__main__":
    main()
