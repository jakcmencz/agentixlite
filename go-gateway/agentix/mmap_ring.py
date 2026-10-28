from __future__ import annotations

import mmap
import os
import struct
from pathlib import Path

# SPSC only: one producer process and one consumer process.
# This is intentionally NOT advertised as a lock-free multi-producer queue.
_HEAD = struct.Struct("=Q")
_TAIL = struct.Struct("=Q")
_SLOT = struct.Struct("=QI")  # sequence, payload length
_HEADER_SIZE = _HEAD.size + _TAIL.size
_SLOT_META = _SLOT.size


class MMapSpscRing:
    """Bounded mmap ring for one producer and one consumer.

    The implementation is useful for controlled local experiments where the
    ownership contract is SPSC. Multi-producer use is rejected by design at
    the API/documentation level and is not used by Agentix's production ingest.
    """

    def __init__(self, path: str | Path, capacity: int = 1024, slot_bytes: int = 512, create: bool = False) -> None:
        if capacity < 2 or slot_bytes < _SLOT_META + 1:
            raise ValueError("invalid ring dimensions")
        self.path = Path(path)
        self.capacity = int(capacity)
        self.slot_bytes = int(slot_bytes)
        self.size = _HEADER_SIZE + self.capacity * self.slot_bytes
        flags = os.O_RDWR | (os.O_CREAT if create else 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            if create:
                os.ftruncate(fd, self.size)
            actual = os.fstat(fd).st_size
            if actual < self.size:
                raise ValueError("ring file is smaller than configured dimensions")
            self._map = mmap.mmap(fd, self.size, access=mmap.ACCESS_WRITE)
        finally:
            os.close(fd)

    def close(self) -> None:
        self._map.close()

    def _head(self) -> int:
        return _HEAD.unpack_from(self._map, 0)[0]

    def _tail(self) -> int:
        return _TAIL.unpack_from(self._map, 8)[0]

    def _set_head(self, value: int) -> None:
        _HEAD.pack_into(self._map, 0, value)

    def _set_tail(self, value: int) -> None:
        _TAIL.pack_into(self._map, 8, value)

    def produce(self, payload: bytes) -> bool:
        if len(payload) > self.slot_bytes - _SLOT_META:
            raise ValueError("payload too large")
        head, tail = self._head(), self._tail()
        if tail - head >= self.capacity:
            return False
        idx = tail % self.capacity
        off = _HEADER_SIZE + idx * self.slot_bytes
        _SLOT.pack_into(self._map, off, tail, len(payload))
        self._map[off + _SLOT_META:off + _SLOT_META + len(payload)] = payload
        # Publication is the final metadata write. SPSC ownership is required.
        self._set_tail(tail + 1)
        return True

    def consume(self) -> bytes | None:
        head, tail = self._head(), self._tail()
        if head >= tail:
            return None
        idx = head % self.capacity
        off = _HEADER_SIZE + idx * self.slot_bytes
        seq, length = _SLOT.unpack_from(self._map, off)
        if seq != head:
            return None
        payload = bytes(self._map[off + _SLOT_META:off + _SLOT_META + length])
        self._set_head(head + 1)
        return payload
