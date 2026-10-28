from __future__ import annotations

import errno
import socket
import threading
from collections import Counter

from .events import Event


class NonBlockingUnixDatagramClient:
    """Deliberately boring telemetry client.

    It performs one non-blocking send and never retries, sleeps, queues, or
    writes to disk. A telemetry failure is therefore allowed to lose the
    event, but cannot turn telemetry into backpressure for the protected app.
    """

    def __init__(self, paths: dict[str, str]) -> None:
        self.paths = dict(paths)
        self._sockets = {
            lane: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
            for lane in self.paths
        }
        self._locks = {lane: threading.Lock() for lane in self.paths}
        self.dropped = Counter()
        self._stats_lock = threading.Lock()

    def send(self, event: Event, lane: str) -> bool:
        if lane not in self._sockets:
            raise ValueError(f"unknown telemetry lane: {lane}")
        payload = event.to_json().encode("utf-8")
        try:
            with self._locks[lane]:
                self._sockets[lane].sendto(payload, self.paths[lane])
            return True
        except OSError as exc:
            reason = {
                errno.EAGAIN: "would_block",
                errno.EWOULDBLOCK: "would_block",
                errno.ENOBUFS: "no_buffer",
                errno.ENOENT: "receiver_missing",
                errno.ECONNREFUSED: "receiver_refused",
                errno.EPIPE: "pipe_closed",
            }.get(exc.errno, "socket_error")
            with self._stats_lock:
                self.dropped[reason] += 1
            return False

    def close(self) -> None:
        for sock in self._sockets.values():
            try:
                sock.close()
            except OSError:
                pass
