from __future__ import annotations

from collections import deque
import time

from .events import Event


class RollingBuffer:
    def __init__(self, max_events: int, ttl_seconds: int) -> None:
        if max_events < 1 or ttl_seconds < 1:
            raise ValueError("buffer limits must be positive")
        self.max_events = max_events
        self.ttl_seconds = ttl_seconds
        self._events: deque[Event] = deque(maxlen=max_events)
        self.dropped = 0

    def _trim(self, now: float) -> None:
        cutoff = now - self.ttl_seconds
        while self._events and self._events[0].ts < cutoff:
            self._events.popleft()

    def push(self, event: Event) -> None:
        self._trim(event.ts)
        if len(self._events) == self.max_events:
            self.dropped += 1
        self._events.append(event)

    def snapshot(self, now: float | None = None) -> list[Event]:
        self._trim(time.time() if now is None else now)
        return list(self._events)

    def clear(self) -> None:
        self._events.clear()

    def __len__(self) -> int:
        self._trim(time.time())
        return len(self._events)
