"""Per-client rate limiter (requests per minute).

The default, ``DatabaseLimiter``, keeps a fixed one-minute window counter per client in the
``quota_window`` table. Every replica shares it, and the increment is one conditional UPDATE, so
concurrent replicas can never go over the limit. Because the window is fixed, a client can use up to
twice its limit across a minute boundary.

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

from sqlalchemy import insert, update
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
    """Fixed one-minute window counters in the ``quota_window`` table, shared by all replicas.

    ``engine`` defaults to the app engine (looked up per call). ``clock`` returns epoch seconds.
    """

    def __init__(self, engine: Engine | None = None, clock: Callable[[], float] = time.time):
        self._engine = engine
        self._clock = clock

    def _get_engine(self) -> Engine:
        if self._engine is not None:
            return self._engine
        from openresolve import db
        return db.engine

    def acquire(self, client_id: str, limit: int, cost: int = 1) -> tuple[bool, int]:
        from openresolve.models import QuotaWindow
        from openresolve.services.shared_state import maybe_prune

        now = self._clock()
        start = int(now // WINDOW_SECONDS * WINDOW_SECONDS)
        retry = max(1, math.ceil(start + WINDOW_SECONDS - now))
        if cost > limit:
            return False, int(WINDOW_SECONDS)
        eng = self._get_engine()
        key = {"client_id": client_id, "window_start": start, "n": 0}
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
            # One atomic conditional increment: it succeeds only while there is room.
            res = conn.execute(update(QuotaWindow)
                               .where(QuotaWindow.client_id == client_id, QuotaWindow.window_start == start,
                                      QuotaWindow.n + cost <= limit)
                               .values(n=QuotaWindow.n + cost))
            ok = res.rowcount == 1
            maybe_prune(conn)
        return (True, 0) if ok else (False, retry)


_limiter: Limiter = DatabaseLimiter()


def get_limiter() -> Limiter:
    return _limiter


def set_limiter(limiter: Limiter) -> None:
    """Swap the process limiter (tests inject one with a fake clock)."""
    global _limiter
    _limiter = limiter
