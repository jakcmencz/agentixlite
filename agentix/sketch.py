from __future__ import annotations

import hashlib
import math


class CountMinSketch:
    """Fixed-memory Count-Min Sketch for approximate event-frequency counts.

    It deliberately exposes estimates, not identities.  It is suitable for
    bounded rate observations where over-counting is acceptable and exact
    per-key state is not required.
    """

    def __init__(self, width: int = 4096, depth: int = 4, secret: bytes = b"agentix-cms") -> None:
        if width < 2 or depth < 1:
            raise ValueError("width must be >= 2 and depth must be >= 1")
        self.width = int(width)
        self.depth = int(depth)
        self._table = [0] * (self.width * self.depth)
        self._total = 0
        self._secret = bytes(secret)

    @property
    def memory_bytes(self) -> int:
        # Python ints have object overhead, so this is a logical lower bound.
        # The object is still strictly bounded by width * depth counters.
        return self.width * self.depth * 8

    @property
    def total(self) -> int:
        return self._total

    def _index(self, key: str, row: int) -> int:
        digest = hashlib.blake2b(
            key.encode("utf-8", "ignore"), digest_size=16,
            key=self._secret + row.to_bytes(2, "big")
        ).digest()
        return row * self.width + (int.from_bytes(digest[:8], "big") % self.width)

    def add(self, key: str, count: int = 1) -> None:
        count = int(count)
        if count < 0:
            raise ValueError("count must be >= 0")
        if not count:
            return
        for row in range(self.depth):
            idx = self._index(key, row)
            self._table[idx] += count
        self._total += count

    def estimate(self, key: str) -> int:
        return min(self._table[self._index(key, row)] for row in range(self.depth))

    @property
    def epsilon(self) -> float:
        return math.e / self.width

    @property
    def delta(self) -> float:
        return math.exp(-self.depth)
