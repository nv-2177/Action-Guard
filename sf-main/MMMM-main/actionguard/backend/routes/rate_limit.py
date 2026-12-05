"""A per-client sliding-window rate limiter (in memory, thread-safe)."""

from __future__ import annotations

import threading
import time
from collections import deque

__all__ = ["MAX_TRACKED_CLIENTS", "SlidingWindowLimiter"]

MAX_TRACKED_CLIENTS = 10_000


class SlidingWindowLimiter:
    """At most ``limit`` hits per ``window_s`` seconds for each key (a sliding log, O(1) amortised)."""

    def __init__(self, limit: int, window_s: float) -> None:
        """Create a limiter.

        Args:
            limit: Requests allowed per window.
            window_s: The window length in seconds.
        """
        self.limit, self.window_s = limit, window_s
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _drop_idle_keys(self, now: float) -> None:
        """Bound memory: forget keys whose windows have emptied (caller holds the lock)."""
        idle = [key for key, hits in self._hits.items() if not hits or hits[-1] <= now - self.window_s]
        for key in idle:
            del self._hits[key]

    def hit(self, key: str, now: float | None = None) -> tuple[bool, float]:
        """Record one request for a key.

        Args:
            key: The client (its IP).
            now: The monotonic time; the clock when None.

        Returns:
            (allowed, retry_after_seconds); retry_after is 0 when allowed.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= moment - self.window_s:
                hits.popleft()
            if len(hits) >= self.limit:
                return False, max(0.0, hits[0] + self.window_s - moment)
            hits.append(moment)
            if len(self._hits) > MAX_TRACKED_CLIENTS:
                self._drop_idle_keys(moment)
            return True, 0.0

    def reset(self) -> None:
        """Forget every key (tests, and after a configuration change)."""
        with self._lock:
            self._hits.clear()
