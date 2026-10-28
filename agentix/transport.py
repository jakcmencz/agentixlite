from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, fields
import errno
import os
import socket
import stat
import struct
import threading
import time

from .events import Event, MAX_EVENT_BYTES


@dataclass(slots=True)
class IngressStats:
    received: int = 0
    queued: int = 0
    queue_dropped: int = 0
    per_ip_dropped: int = 0
    per_ip_queue_dropped: int = 0
    global_queue_dropped: int = 0
    invalid: int = 0
    credential_rejected: int = 0
    flood_markers: int = 0
    listener_errors: int = 0


@dataclass(slots=True)
class _IpWindow:
    start: float
    accepted: int = 0
    dropped: int = 0


class _Lane:
    def __init__(self, max_queue: int, per_ip_limit: int, per_ip_queue_cap: int, window_seconds: int, max_ip_state: int) -> None:
        self.queue: deque[Event] = deque()
        self.max_queue = max_queue
        self.per_ip_limit = per_ip_limit
        self.per_ip_queue_cap = min(per_ip_queue_cap, max_queue)
        self.window_seconds = window_seconds
        self.ip_state: OrderedDict[str, _IpWindow] = OrderedDict()
        self.per_ip_queued: dict[str, int] = {}
        self.lock = threading.Lock()
        self.max_ip_state = max_ip_state

    def _drop_oldest_from_dominant(self) -> bool:
        dominant_ip = None
        dominant_count = 1
        for ip, count in self.per_ip_queued.items():
            if count > dominant_count:
                dominant_ip = ip
                dominant_count = count
        if dominant_ip is None:
            return False
        removed = False
        length = len(self.queue)
        for _ in range(length):
            event = self.queue.popleft()
            if not removed and event.ip == dominant_ip:
                removed = True
                remaining = self.per_ip_queued.get(dominant_ip, 1) - 1
                if remaining <= 0:
                    self.per_ip_queued.pop(dominant_ip, None)
                else:
                    self.per_ip_queued[dominant_ip] = remaining
                continue
            self.queue.append(event)
        return removed

    def _get_window(self, ip: str, now: float) -> _IpWindow:
        state = self.ip_state.get(ip)
        if state is None or now < state.start or now - state.start >= self.window_seconds:
            state = _IpWindow(now)
            self.ip_state[ip] = state
        self.ip_state.move_to_end(ip)
        while len(self.ip_state) > self.max_ip_state:
            self.ip_state.popitem(last=False)
        return state

    def admit_reason(self, event: Event) -> str | None:
        # Admission budgets use receiver-local monotonic time. The event timestamp
        # is untrusted transport data and must not be able to reset a rate window.
        now = time.monotonic()
        with self.lock:
            state = self._get_window(event.ip, now)
            if state.accepted >= self.per_ip_limit:
                state.dropped += 1
                return "per_ip_rate"

            current = self.per_ip_queued.get(event.ip, 0)
            if current >= self.per_ip_queue_cap:
                state.dropped += 1
                return "per_ip_queue"

            if len(self.queue) >= self.max_queue:
                if current == 0 and self._drop_oldest_from_dominant():
                    pass
                else:
                    state.dropped += 1
                    return "global_queue"

            self.queue.append(event)
            state.accepted += 1
            self.per_ip_queued[event.ip] = current + 1
            return None

    def admit(self, event: Event) -> bool:
        return self.admit_reason(event) is None

    def get_nowait(self) -> Event | None:
        with self.lock:
            if not self.queue:
                return None
            event = self.queue.popleft()
            remaining = self.per_ip_queued.get(event.ip, 1) - 1
            if remaining <= 0:
                self.per_ip_queued.pop(event.ip, None)
            else:
                self.per_ip_queued[event.ip] = remaining
            return event

    def qsize(self) -> int:
        with self.lock:
            return len(self.queue)


class EventReceiver:
    """Three isolated ingress lanes with kernel-authenticated UNIX senders.

    normal: ordinary Honey telemetry/system health
    honey_critical: Honey API high-signal decoys
    host_critical: SSH and TCP honeypot signals

    Lane selection comes from the socket path. Event source is checked against
    the lane and the sending process UID is checked using Linux SO_PASSCRED.
    """

    LANE_SOURCES = {
        "normal": {"honey_api", "system_load"},
        "honey_critical": {"honey_api"},
        "host_critical": {"ssh", "honeypot_port"},
    }

    def __init__(
        self,
        normal_socket_path: str,
        honey_critical_socket_path: str,
        host_critical_socket_path: str,
        normal_queue_max: int = 2048,
        honey_critical_queue_max: int = 256,
        host_critical_queue_max: int = 256,
        normal_per_ip_rate: int = 32,
        honey_critical_per_ip_rate: int = 12,
        host_critical_per_ip_rate: int = 8,
        per_ip_queued_cap: int = 32,
        state_max_ips: int = 10000,
        receive_buffer_bytes: int = 262144,
        agent_sender_uid: int | None = None,
        honey_sender_uid: int | None = None,
    ) -> None:
        values = (
            normal_queue_max, honey_critical_queue_max, host_critical_queue_max,
            normal_per_ip_rate, honey_critical_per_ip_rate, host_critical_per_ip_rate,
            per_ip_queued_cap, state_max_ips, receive_buffer_bytes,
        )
        if any(value < 1 for value in values):
            raise ValueError("transport limits must be positive")

        current_uid = os.getuid()
        self.agent_sender_uid = current_uid if agent_sender_uid is None else int(agent_sender_uid)
        self.honey_sender_uid = self.agent_sender_uid if honey_sender_uid is None else int(honey_sender_uid)
        for uid in (self.agent_sender_uid, self.honey_sender_uid):
            if not 0 <= uid <= 65535:
                raise ValueError("sender UID must be between 0 and 65535")

        self.normal_socket_path = normal_socket_path
        self.honey_critical_socket_path = honey_critical_socket_path
        self.host_critical_socket_path = host_critical_socket_path
        self.receive_buffer_bytes = receive_buffer_bytes
        self.normal = _Lane(normal_queue_max, normal_per_ip_rate, per_ip_queued_cap, 1, state_max_ips)
        self.honey_critical = _Lane(honey_critical_queue_max, honey_critical_per_ip_rate, max(1, per_ip_queued_cap // 2), 1, state_max_ips)
        self.host_critical = _Lane(host_critical_queue_max, host_critical_per_ip_rate, max(1, per_ip_queued_cap // 4), 1, state_max_ips)
        self.stats = IngressStats()
        self._stats_lock = threading.Lock()
        self._stop = threading.Event()
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._owned_paths: dict[str, tuple[int, int]] = {}
        self._flood_markers: OrderedDict[str, float] = OrderedDict()
        self._flood_last_emit: OrderedDict[str, float] = OrderedDict()
        self._flood_lock = threading.Lock()
        self._max_flood_markers = 4096
        self._fatal_error: str | None = None
        self._fatal_lock = threading.Lock()

    def _inc(self, field: str) -> None:
        with self._stats_lock:
            setattr(self.stats, field, getattr(self.stats, field) + 1)

    def stats_snapshot(self) -> dict[str, int]:
        with self._stats_lock:
            return {field.name: int(getattr(self.stats, field.name)) for field in fields(self.stats)}

    def consume_queue_drops(self) -> int:
        with self._stats_lock:
            dropped = int(self.stats.queue_dropped)
            self.stats.queue_dropped = 0
            return dropped

    def _set_fatal(self, exc: BaseException) -> None:
        message = f"{type(exc).__name__}: {str(exc)[:180]}"
        with self._fatal_lock:
            self._fatal_error = message
        self._inc("listener_errors")

    @property
    def fatal_error(self) -> str | None:
        with self._fatal_lock:
            return self._fatal_error

    @property
    def listeners_alive(self) -> bool:
        return len(self._threads) == 3 and all(thread.is_alive() for thread in self._threads)

    @staticmethod
    def _prepare_path(path: str) -> None:
        try:
            original = os.lstat(path)
        except FileNotFoundError:
            return

        if not stat.S_ISSOCK(original.st_mode):
            raise RuntimeError(f"event socket path is not a socket: {path}")
        if original.st_uid != os.geteuid():
            raise RuntimeError(f"refusing to remove socket owned by another UID: {path}")

        probe = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            probe.settimeout(0.2)
            try:
                probe.connect(path)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return
                if exc.errno != errno.ECONNREFUSED:
                    raise RuntimeError(f"cannot safely inspect existing socket: {path}") from exc
            else:
                raise RuntimeError(f"event socket is already active: {path}")
        finally:
            probe.close()

        try:
            current = os.lstat(path)
        except FileNotFoundError:
            return
        if (
            not stat.S_ISSOCK(current.st_mode)
            or (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino)
        ):
            raise RuntimeError(f"event socket changed during startup: {path}")
        os.unlink(path)

    def _unlink_owned_socket(self, path: str) -> None:
        identity = self._owned_paths.pop(path, None)
        if identity is None:
            return
        try:
            current = os.lstat(path)
        except FileNotFoundError:
            return
        if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == identity:
            os.unlink(path)

    def _bind_socket(self, path: str) -> socket.socket:
        if not hasattr(socket, "SO_PASSCRED") or not hasattr(socket, "SCM_CREDENTIALS"):
            raise RuntimeError("Linux peer credentials (SO_PASSCRED/SCM_CREDENTIALS) are required")
        self._prepare_path(path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.receive_buffer_bytes)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            sock.bind(path)
            created = os.lstat(path)
            self._owned_paths[path] = (created.st_dev, created.st_ino)
            os.chmod(path, 0o660)
            sock.settimeout(0.5)
            return sock
        except Exception:
            sock.close()
            self._unlink_owned_socket(path)
            raise

    @staticmethod
    def _credentials(ancillary: list[tuple[int, int, bytes]]) -> tuple[int, int] | None:
        size = struct.calcsize("3i")
        for level, ctype, data in ancillary:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_CREDENTIALS and len(data) >= size:
                pid, uid, gid = struct.unpack("3i", data[:size])
                if pid > 0:
                    return uid, gid
        return None

    def _credential_allowed(self, lane_name: str, source: str, uid: int) -> bool:
        if lane_name == "normal":
            expected = self.honey_sender_uid if source == "honey_api" else self.agent_sender_uid
        elif lane_name == "honey_critical":
            expected = self.honey_sender_uid
        else:
            expected = self.agent_sender_uid
        return uid == expected

    def _admit_event(self, lane: _Lane, event: Event) -> None:
        reason = lane.admit_reason(event)
        if reason is None:
            self._inc("queued")
            return
        self._inc("queue_dropped")
        if reason == "per_ip_rate":
            self._inc("per_ip_dropped")
            self._mark_flood(event.ip)
        elif reason == "per_ip_queue":
            self._inc("per_ip_queue_dropped")
        elif reason == "global_queue":
            self._inc("global_queue_dropped")

    def _listen(self, sock: socket.socket, lane: _Lane, lane_name: str) -> None:
        allowed = self.LANE_SOURCES[lane_name]
        ancbuf = socket.CMSG_SPACE(struct.calcsize("3i"))
        try:
            while not self._stop.is_set():
                try:
                    payload, ancillary, _, _ = sock.recvmsg(MAX_EVENT_BYTES + 1, ancbuf)
                except socket.timeout:
                    continue
                except OSError:
                    if not self._stop.is_set():
                        raise
                    return
                self._inc("received")
                event: Event | None = None
                credentials = self._credentials(ancillary)
                if credentials is None:
                    self._inc("credential_rejected")
                    self._inc("invalid")
                    continue
                uid, _gid = credentials
                try:
                    event = Event.from_json(payload)
                    if event.source not in allowed:
                        raise ValueError("source not allowed on lane")
                    if not self._credential_allowed(lane_name, event.source, uid):
                        raise PermissionError("sender credential not allowed for lane/source")
                except Exception as exc:
                    if isinstance(event, Event) and isinstance(credentials, tuple) and not self._credential_allowed(lane_name, event.source, uid):
                        self._inc("credential_rejected")
                    elif isinstance(exc, PermissionError):
                        self._inc("credential_rejected")
                    self._inc("invalid")
                    continue
                self._admit_event(lane, event)
        except BaseException as exc:
            if not self._stop.is_set():
                self._set_fatal(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _mark_flood(self, ip: str) -> None:
        now = time.monotonic()
        with self._flood_lock:
            previous = self._flood_last_emit.get(ip)
            if previous is not None and now - previous < 10.0:
                return
            if ip in self._flood_markers:
                return
            self._flood_last_emit[ip] = now
            self._flood_last_emit.move_to_end(ip)
            self._flood_markers[ip] = time.time()
            self._flood_markers.move_to_end(ip)
            while len(self._flood_last_emit) > self._max_flood_markers:
                self._flood_last_emit.popitem(last=False)
            while len(self._flood_markers) > self._max_flood_markers:
                self._flood_markers.popitem(last=False)
            self._inc("flood_markers")

    def start(self) -> None:
        if self._sockets or self._threads:
            raise RuntimeError("receiver already started")
        if self._stop.is_set():
            raise RuntimeError("a stopped receiver cannot be restarted; create a new instance")
        specs = [
            (self.normal_socket_path, self.normal, "normal"),
            (self.honey_critical_socket_path, self.honey_critical, "honey_critical"),
            (self.host_critical_socket_path, self.host_critical, "host_critical"),
        ]
        bound: list[tuple[socket.socket, _Lane, str]] = []
        try:
            for path, lane, name in specs:
                bound.append((self._bind_socket(path), lane, name))
            for sock, lane, name in bound:
                self._sockets.append(sock)
                thread = threading.Thread(target=self._listen, args=(sock, lane, name), name=f"agentix-{name}-ingress", daemon=True)
                self._threads.append(thread)
                thread.start()
        except Exception:
            self.stop()
            raise

    def get_host_critical_nowait(self) -> Event | None:
        return self.host_critical.get_nowait()

    def get_honey_critical_nowait(self) -> Event | None:
        return self.honey_critical.get_nowait()

    def get_normal_nowait(self) -> Event | None:
        return self.normal.get_nowait()

    def flood_markers(self) -> list[Event]:
        now = time.time()
        with self._flood_lock:
            ips = []
            for _ in range(min(64, len(self._flood_markers))):
                ip, _ = self._flood_markers.popitem(last=False)
                ips.append(ip)
        return [Event(ts=now, source="transport", ip=ip, hinted_pattern="telemetry_flood", trusted_internal=True) for ip in ips]

    def queue_sizes(self) -> tuple[int, int, int]:
        return self.host_critical.qsize(), self.honey_critical.qsize(), self.normal.qsize()

    def stop(self) -> None:
        self._stop.set()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in self._threads:
            if thread.ident is not None:
                thread.join(timeout=1)
        for path in tuple(self._owned_paths):
            self._unlink_owned_socket(path)
        self._sockets.clear()
        self._threads.clear()
