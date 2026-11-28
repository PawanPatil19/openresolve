"""Per-client rate limiter (requests per minute).

The default, ``DatabaseLimiter``, keeps per-minute counters per client in the ``quota_window`` table
and applies a sliding-window estimate (the previous minute weighted by how much of it is still inside
the last 60 seconds, plus the current minute). Every replica shares it, and the increment is one
conditional UPDATE, so concurrent replicas can never go over the estimate.

``SlidingWindowLimiter`` is the in-process version, kept for tests (fake clock) and single-process use.
Both share one interface: ``acquire(client_id, limit, cost=1) -> (allowed, retry_after_seconds)``.
"""
from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any, Protocol

from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

WINDOW_SECONDS = 60.0


class Limiter(Protocol):
    def acquire(self, client_id: str, limit: int, cost: int = 1) -> tuple[bool, int]: ...


class SlidingWindowLimiter:
    """Sliding log of request timestamps per client over the last 60 seconds. One process only."""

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


class DatabaseLimiter:
    """Sliding-window counters in the ``quota_window`` table, shared by all replicas.

    Each client has one row per calendar minute. The estimate for the last 60 seconds is
    ``previous minute * (part of it still inside the last 60 s) + this minute``, the usual sliding-window
    counter. The previous minute is closed, so reading it is stable; the current minute is changed only by
    one conditional UPDATE (``n + cost <= limit - weighted previous``), so concurrent replicas never go
    over. ``engine`` defaults to the app engine (looked up per call). ``clock`` returns epoch seconds.
    """

    PRUNE_EVERY_SECONDS = 300

    def __init__(self, engine: Engine | None = None, clock: Callable[[], float] = time.time):
        self._engine = engine
        self._clock = clock
        self._last_prune = float("-inf")
        self._lock = threading.Lock()

    def _get_engine(self) -> Engine:
        if self._engine is not None:
            return self._engine
        from openresolve import db
        return db.engine

    @staticmethod
    def _retry_after(limit: int, cost: int, prev: int, cur: int, elapsed: float) -> int:
        """Seconds until ``cost`` more units fit, assuming no other traffic."""
        if cur + cost <= limit:
            # Wait for the previous minute to slide out far enough in this window.
            if prev <= 0:
                return 1
            t = WINDOW_SECONDS * (1 - (limit - cur - cost) / prev)
            return max(1, math.ceil(t - elapsed))
        # This window is full: in the next one, this window's count weighs on until enough slides out.
        t_next = WINDOW_SECONDS * (1 - (limit - cost) / cur) if cur > 0 else 0.0
        return max(1, math.ceil(WINDOW_SECONDS - elapsed + max(0.0, t_next)))

    def acquire(self, client_id: str, limit: int, cost: int = 1) -> tuple[bool, int]:
        from openresolve.models import QuotaWindow

        if cost > limit:
            return False, int(WINDOW_SECONDS)
        now = self._clock()
        start = int(now // WINDOW_SECONDS * WINDOW_SECONDS)
        elapsed = now - start
        weight = 1 - elapsed / WINDOW_SECONDS
        eng = self._get_engine()
        key = {"client_id": client_id, "window_start": start, "n": 0}
        with self._lock:
            prune = time.monotonic() - self._last_prune >= self.PRUNE_EVERY_SECONDS
        with eng.begin() as conn:
            dialect = eng.dialect.name
            if dialect in ("postgresql", "sqlite"):
                if dialect == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert as pg_insert
                    stmt: Any = pg_insert(QuotaWindow)
                else:
                    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
                    stmt = sqlite_insert(QuotaWindow)
                conn.execute(stmt.values(**key).on_conflict_do_nothing())
            else:  # pragma: no cover - other databases: plain insert, ignore the duplicate
                try:
                    with conn.begin_nested():
                        conn.execute(insert(QuotaWindow).values(**key))
                except IntegrityError:
                    pass
            prev = conn.scalar(select(QuotaWindow.n).where(
                QuotaWindow.client_id == client_id, QuotaWindow.window_start == start - int(WINDOW_SECONDS))) or 0
            room = limit - math.floor(prev * weight)
            # One atomic conditional increment: it succeeds only while the estimate stays within the limit.
            res = conn.execute(update(QuotaWindow)
                               .where(QuotaWindow.client_id == client_id, QuotaWindow.window_start == start,
                                      QuotaWindow.n + cost <= room)
                               .values(n=QuotaWindow.n + cost))
            ok = res.rowcount == 1
            cur = 0 if ok else (conn.scalar(select(QuotaWindow.n).where(
                QuotaWindow.client_id == client_id, QuotaWindow.window_start == start)) or 0)
            if prune:  # windows before the previous one, judged by this limiter's own clock
                conn.execute(delete(QuotaWindow).where(QuotaWindow.window_start < start - int(WINDOW_SECONDS)))
        if prune:  # only once the transaction has committed
            with self._lock:
                self._last_prune = time.monotonic()
        if ok:
            return True, 0
        return False, self._retry_after(limit, cost, prev, cur, elapsed)


_limiter: Limiter = DatabaseLimiter()


def get_limiter() -> Limiter:
    return _limiter


def set_limiter(limiter: Limiter) -> None:
    """Swap the process limiter (tests inject one with a fake clock)."""
    global _limiter
    _limiter = limiter
