"""State shared by every replica, kept in the database: failed-login counters.

Functions take the request's ``db`` session. Writes that must stick even when the request then fails
(a failed login) commit themselves.
"""
from __future__ import annotations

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


def login_blocked(db: Session, ip: str, scope: str = "admin") -> int:
    """Seconds to wait if ``ip`` has used up its failures in the window, else 0."""
    window = settings.admin_login_window_seconds
    since = _now() - timedelta(seconds=window)
    n, oldest = db.execute(select(func.count(), func.min(AuthFailure.occurred_at)).where(
        AuthFailure.scope == scope, AuthFailure.ip == ip, AuthFailure.occurred_at >= since)).one()
    if n < settings.admin_login_max_failures:
        return 0
    if oldest is not None and oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=UTC)
    left = window - (_now() - oldest).total_seconds() if oldest is not None else window
    return max(1, math.ceil(left))


def record_login_failure(db: Session, ip: str, scope: str = "admin") -> None:
    """Store one failure and commit, so it counts on every replica even though the request is refused."""
    db.rollback()  # never commit half-done request work along with the failure
    maybe_prune(db)
    db.add(AuthFailure(scope=scope, ip=ip[:64]))
    db.commit()
