from __future__ import annotations

import json
import os
import socket
from pathlib import Path
import tempfile
import time
from typing import Any



def _systemd_notify(message: str) -> bool:
    """Best-effort systemd notify without adding a Python dependency.

    Supports pathname and abstract Linux NOTIFY_SOCKET addresses. When the
    process is not supervised by systemd, this is a no-op.
    """
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return False
    if address.startswith("@"): 
        address = "\x00" + address[1:]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.2)
        sock.connect(address)
        sock.send(message.encode("utf-8", "replace"))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def systemd_ready() -> bool:
    return _systemd_notify("READY=1\nSTATUS=Agentix ready")


def systemd_watchdog() -> bool:
    usec = int(os.environ.get("WATCHDOG_USEC", "0") or 0)
    if usec <= 0:
        return False
    return _systemd_notify("WATCHDOG=1")


def systemd_status(text: str) -> bool:
    safe = str(text).replace("\n", " ")[:200]
    return _systemd_notify(f"STATUS={safe}")

def write_status(path: str | Path, payload: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.replace(temp_name, target)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def read_status(path: str | Path) -> dict[str, Any] | None:
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (FileNotFoundError, OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def runtime_state(status: dict[str, Any] | None, *, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    if not status:
        return {"state": "unknown"}
    pid = int(status.get("pid", 0) or 0)
    state = str(status.get("state", "unknown"))
    alive = process_alive(pid) if pid else False
    updated = float(status.get("updated_at", 0) or 0)
    age = max(0.0, now - updated) if updated else None
    if state == "running" and not alive:
        state = "stale"
    elif state == "running" and age is not None and age > 30:
        state = "stale"
    result = dict(status)
    result["state"] = state
    result["pid_alive"] = alive
    if age is not None:
        result["age_seconds"] = round(age, 1)
    return result
