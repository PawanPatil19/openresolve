"""Per-client sliding-window rate limiter (requests per minute).

In-process and thread-safe: correct for a single replica only. Multi-replica deployments
need a shared store (Redis INCR/EXPIRE or a Postgres counter table) behind the same interface.
"""
from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable

WINDOW_SECONDS = 60.0


class SlidingWindowLimiter:
    """Sliding log of request timestamps per client over the last 60 seconds."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def acquire(self, client_id: str, limit: int, cost: int = 1) -> tuple[bool, int]:
        """Reserve `cost` units for `client_id`. All or nothing.

        Returns (allowed, retry_after_seconds); retry_after is 0 when allowed.
        """
        now = self._clock()
        with self._lock:
            q = self._hits[client_id]
            while q and q[0] <= now - WINDOW_SECONDS:
                q.popleft()
            if cost > limit:
                return False, int(WINDOW_SECONDS)
            if len(q) + cost <= limit:
                q.extend([now] * cost)
                return True, 0
            # Oldest entry whose expiry frees enough room for this request.
            freeing = q[len(q) + cost - limit - 1]
            return False, max(1, math.ceil(freeing + WINDOW_SECONDS - now))

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_limiter = SlidingWindowLimiter()


def get_limiter() -> SlidingWindowLimiter:
    return _limiter


def set_limiter(limiter: SlidingWindowLimiter) -> None:
    """Swap the process limiter (tests inject one with a fake clock)."""
    global _limiter
    _limiter = limiter
