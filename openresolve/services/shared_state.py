"""State shared by every replica, kept in the database: failed-login counters.

Functions take the request's ``db`` session. Writes that must stick even when the request then fails
(a failed login) commit themselves.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.models import AuthFailure

PRUNE_EVERY_SECONDS = 300
_prune_lock = threading.Lock()
_last_prune = 0.0


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(v: datetime) -> datetime:
    return v if v.tzinfo is not None else v.replace(tzinfo=UTC)  # SQLite returns naive datetimes


def maybe_prune(db: Session, *, force: bool = False) -> bool:
    """Delete expired rows, at most once every PRUNE_EVERY_SECONDS per process. Does not commit."""
    global _last_prune
    with _prune_lock:
        if not force and time.monotonic() - _last_prune < PRUNE_EVERY_SECONDS:
            return False
        _last_prune = time.monotonic()
    window = timedelta(seconds=settings.admin_login_window_seconds)
    db.execute(delete(AuthFailure).where(AuthFailure.occurred_at < _now() - window))
    return True


# --------------------------------------------------------------------------- failed logins
def client_ip(request) -> str:
    """The client address the ASGI server reports. Behind a proxy, run uvicorn with --proxy-headers."""
    return (request.client.host if request.client else "") or "unknown"


def ip_key(ip: str) -> str:
    """The one form of an IP used to store and to count failures: a fixed-length hash of the trimmed,
    lower-cased value. Long or odd values cannot dodge the count by being cut differently."""
    return hashlib.sha256(ip.strip().lower().encode()).hexdigest()


def record_login_failure(db: Session, ip: str, scope: str = "admin") -> int:
    """Store one failed attempt, then decide. Returns seconds to wait (answer 429) or 0 (answer 401).

    The row is committed before counting, so parallel attempts each see every attempt committed before
    them: no burst can get more than the budget of non-429 answers. A valid credential never comes here.
    """
    db.rollback()  # never commit half-done request work along with the failure
    maybe_prune(db)
    key = ip_key(ip)
    db.add(AuthFailure(scope=scope, ip=key))
    db.commit()
    window, budget = settings.admin_login_window_seconds, settings.admin_login_max_failures
    in_window = (AuthFailure.scope == scope, AuthFailure.ip == key,
                 AuthFailure.occurred_at >= _now() - timedelta(seconds=window))
    n = db.scalar(select(func.count()).where(*in_window)) or 0
    if n <= budget:
        return 0
    # The next failure is answered 401 again once n - budget + 1 of these rows have left the window,
    # i.e. when the (n - budget + 1)-th oldest expires.
    nth = db.scalar(select(AuthFailure.occurred_at).where(*in_window)
                    .order_by(AuthFailure.occurred_at, AuthFailure.id).offset(n - budget).limit(1))
    left = window - (_now() - _aware(nth)).total_seconds() if nth is not None else window
    return max(1, math.ceil(left))
