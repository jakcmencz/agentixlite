from __future__ import annotations

import argparse
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentix.config import load_config


def http_get(base: str, path: str) -> tuple[int, str]:
    url = base.rstrip("/") + path
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.status, response.read(4096).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode("utf-8", errors="replace")


def tcp_connect(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=3):
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentix HTTP/TCP endpoint smoke test")
    parser.add_argument("--config", default="/opt/agentix/config.toml")
    parser.add_argument("--base", default="http://127.0.0.1:8080")
    parser.add_argument("--honeypot-host", default="127.0.0.1")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    passed = True

    for path, expected in (("/health", 200), ("/api/v2/admin/config", 403)):
        try:
            status, body = http_get(args.base, path)
        except (OSError, urllib.error.URLError) as exc:
            print(f"FAIL HTTP {path}: {exc}")
            passed = False
            continue
        ok = status == expected
        print(f"{'OK' if ok else 'FAIL'} HTTP {path}: status={status}, expected={expected}, body={body[:200]}")
        passed = passed and ok

    try:
        tcp_connect(args.honeypot_host, cfg.honeypot_port)
        print(f"OK TCP {args.honeypot_host}:{cfg.honeypot_port}: connection established")
    except OSError as exc:
        print(f"FAIL TCP honeypot: {exc}")
        passed = False

    print(
        "Smoke verifies endpoint behavior only. It does not claim telemetry delivery; "
        "check agentix status/runtime ingress counters separately. Repeated TCP probes "
        "may be suppressed by the configured sensor cooldown."
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
