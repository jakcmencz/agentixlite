from __future__ import annotations

from collections import OrderedDict
import ipaddress
import os
import re
import subprocess
import threading
import time

from .client import NonBlockingUnixDatagramClient
from .events import Event

FAILED_PASSWORD_RE = re.compile(r"Failed password .* from (?P<ip>\S+)")
INVALID_USER_RE = re.compile(r"Invalid user .* from (?P<ip>\S+)")
ACCEPTED_LOGIN_RE = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for .* from (?P<ip>\S+)")


class UnixEventEmitter:
    """Shared, non-blocking, no-retry telemetry client for local sensors."""
    def __init__(self, normal_socket_path: str, honey_critical_socket_path: str, host_critical_socket_path: str) -> None:
        self.client = NonBlockingUnixDatagramClient({
            "normal": normal_socket_path,
            "honey_critical": honey_critical_socket_path,
            "host_critical": host_critical_socket_path,
        })

    @property
    def dropped(self):
        return self.client.dropped

    def send(self, event: Event, lane: str = "normal") -> bool:
        return self.client.send(event, lane)

    def close(self) -> None:
        self.client.close()

class SshSensor(threading.Thread):
    def __init__(self, emitter: UnixEventEmitter, failures_per_minute: int, max_ips: int = 10000, emit_cooldown_seconds: int = 60) -> None:
        super().__init__(name="agentix-ssh", daemon=True)
        self.emitter = emitter
        self.failures_per_minute = failures_per_minute
        self.max_ips = max_ips
        self.emit_cooldown_seconds = emit_cooldown_seconds
        self.stop_event = threading.Event()
        self.proc = None
        self.failures: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self.last_emit: OrderedDict[str, float] = OrderedDict()

    def _start(self):
        try:
            return subprocess.Popen(
                ["journalctl", "-f", "-n", "0", "-o", "cat", "-u", "ssh.service", "-u", "sshd.service"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
            )
        except Exception:
            return None

    def _record_failure(self, ip: str, now: float) -> int:
        state = self.failures.get(ip)
        if state is None or now - state[0] >= 60:
            state = (now, 0)
        count = state[1] + 1
        self.failures[ip] = (state[0], count)
        self.failures.move_to_end(ip)
        while len(self.failures) > self.max_ips:
            self.failures.popitem(last=False)
        return count

    def _can_emit(self, ip: str, now: float) -> bool:
        previous = self.last_emit.get(ip)
        if previous is not None and now - previous < self.emit_cooldown_seconds:
            return False
        self.last_emit[ip] = now
        self.last_emit.move_to_end(ip)
        while len(self.last_emit) > self.max_ips:
            self.last_emit.popitem(last=False)
        return True

    def run(self) -> None:
        while not self.stop_event.is_set():
            self.proc = self._start()
            if self.proc is None:
                self.stop_event.wait(5)
                continue
            assert self.proc.stdout is not None
            try:
                for line in self.proc.stdout:
                    if self.stop_event.is_set():
                        break
                    now = time.time()
                    match = FAILED_PASSWORD_RE.search(line) or INVALID_USER_RE.search(line)
                    if match:
                        try:
                            ip = str(ipaddress.ip_address(match.group("ip")))
                        except ValueError:
                            continue
                        if self._record_failure(ip, now) >= self.failures_per_minute and self._can_emit(ip, now):
                            self.emitter.send(Event(ts=now, source="ssh", ip=ip, hinted_pattern="ssh_bruteforce"), lane="host_critical")
                            self.failures.pop(ip, None)
                        continue
                    match = ACCEPTED_LOGIN_RE.search(line)
                    if match:
                        try:
                            ip = str(ipaddress.ip_address(match.group("ip")))
                        except ValueError:
                            continue
                        # Successful login is informational. It is intentionally not a blocking signal.
                        self.emitter.send(Event(ts=now, source="ssh", ip=ip, hinted_pattern="ssh_login_success"), lane="host_critical")
            finally:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=1)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
                self.proc = None
            self.stop_event.wait(1)

    def stop(self) -> None:
        self.stop_event.set()
        if self.proc is not None:
            try:
                self.proc.terminate()
            except Exception:
                pass


class LoadSensor(threading.Thread):
    def __init__(self, emitter: UnixEventEmitter, interval: int = 15) -> None:
        super().__init__(name="agentix-load", daemon=True)
        self.emitter = emitter
        self.interval = interval
        self.stop_event = threading.Event()

    def run(self) -> None:
        cpus = max(1, os.cpu_count() or 1)
        while not self.stop_event.wait(self.interval):
            try:
                load1 = os.getloadavg()[0]
            except (AttributeError, OSError):
                continue
            if load1 >= cpus * 2:
                self.emitter.send(Event(ts=time.time(), source="system_load", ip="127.0.0.1", hinted_pattern="load_high"), lane="normal")

    def stop(self) -> None:
        self.stop_event.set()
