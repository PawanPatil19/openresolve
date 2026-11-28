"""State shared by every replica, kept in the database (no Redis).

* Single-use flow values (OIDC login state, link nonce): ``consume_flow``. Nothing is written when a
  flow starts (the value sits in a signed cookie); the callback's insert into ``used_flow`` is the
  only write, so anonymous hits on a login page cost no database writes.
* Browser sessions for ``/me`` and the admin console: ``create_session`` / ``load_session`` / ``revoke_session``.
* Failed admin token attempts per client IP: ``record_login_failure``.
* Quota counters live in ``openresolve/services/quotas.py`` (``DatabaseLimiter``).

These helpers commit themselves: each write must stick even when the request then fails, and a
consumed state must be visible to other replicas before the request goes on. Call them before the
request does its own work. Expired rows are pruned on write, at most every ``PRUNE_EVERY_SECONDS``
per process; a prune only counts as done once its transaction commits.
"""
from __future__ import annotations

import hashlib
import math
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.models import AuthFailure, UsedFlow, WebSession

PRUNE_EVERY_SECONDS = 300
# Used-flow rows outlive the signed value by this much, so clock skew between replicas cannot let a
# replay through after the row is pruned but before the signature expires.
FLOW_KEEP_EXTRA_SECONDS = 120
_prune_lock = threading.Lock()
_last_prune = 0.0


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(v: datetime) -> datetime:
    return v if v.tzinfo is not None else v.replace(tzinfo=UTC)  # SQLite returns naive datetimes


def _hash(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def prune_due(*, force: bool = False) -> bool:
    with _prune_lock:
        return force or time.monotonic() - _last_prune >= PRUNE_EVERY_SECONDS


def mark_pruned() -> None:
    """Call after the transaction that ran ``maybe_prune`` has committed."""
    global _last_prune
    with _prune_lock:
        _last_prune = time.monotonic()


def maybe_prune(conn: Session | Connection, *, force: bool = False) -> bool:
    """If due, delete expired flow, session and failure rows and return True. Does not commit, and does
    not mark the prune done: the caller calls ``mark_pruned()`` after committing. A rollback leaves it due.
    Quota windows are pruned by the limiter itself, against its own clock."""
    if not prune_due(force=force):
        return False
    now = _now()
    conn.execute(delete(UsedFlow).where(UsedFlow.expires_at < now))
    conn.execute(delete(WebSession).where(WebSession.expires_at < now))
    conn.execute(delete(AuthFailure).where(
        AuthFailure.occurred_at < now - timedelta(seconds=settings.admin_login_window_seconds)))
    return True


def _commit(db: Session, pruned: bool) -> None:
    db.commit()
    if pruned:
        mark_pruned()


# --------------------------------------------------------------------------- single-use flow values
def consume_flow(db: Session, kind: str, value: str, expires: float) -> bool:
    """Use ``value`` once. True only for the one caller, on any replica, whose insert wins; a duplicate
    key is a replay. ``expires`` is the value's own expiry (epoch seconds, from its signature). Commits."""
    if not value:
        return False
    pruned = maybe_prune(db)
    keep_until = datetime.fromtimestamp(float(expires) + FLOW_KEEP_EXTRA_SECONDS, UTC)
    db.add(UsedFlow(key_hash=_hash(kind, value), kind=kind, expires_at=keep_until))
    try:
        _commit(db, pruned)
    except IntegrityError:
        db.rollback()
        return False
    return True


# --------------------------------------------------------------------------- sessions
def create_session(db: Session, kind: str, subject: str, ttl: int, data: dict | None = None) -> str:
    """Store a new session row and return its id (put it in a signed cookie). Commits."""
    pruned = maybe_prune(db)
    sid = secrets.token_urlsafe(32)
    db.add(WebSession(id_hash=_hash("session", sid), kind=kind, subject=subject[:255], data=data or {},
                      expires_at=_now() + timedelta(seconds=ttl)))
    _commit(db, pruned)
    return sid


def load_session(db: Session, kind: str, sid: str | None) -> WebSession | None:
    """The live (not expired, not revoked) session row for ``sid``, or None."""
    if not sid:
        return None
    row = db.get(WebSession, _hash("session", sid))
    if row is None or row.kind != kind or row.revoked_at is not None or _aware(row.expires_at) <= _now():
        return None
    return row


def revoke_session(db: Session, sid: str | None) -> None:
    """Revoke one session (logout). Commits."""
    if not sid:
        return
    db.execute(update(WebSession).where(WebSession.id_hash == _hash("session", sid),
                                        WebSession.revoked_at.is_(None))
               .values(revoked_at=_now()).execution_options(synchronize_session=False))
    db.commit()


def revoke_sessions(db: Session, kind: str, subject: str | None = None) -> int:
    """Revoke every live session of ``kind`` (optionally only ``subject``). Returns how many. Commits."""
    stmt = update(WebSession).where(WebSession.kind == kind, WebSession.revoked_at.is_(None))
    if subject is not None:
        stmt = stmt.where(WebSession.subject == subject)
    res = db.execute(stmt.values(revoked_at=_now()).execution_options(synchronize_session=False))
    db.commit()
    return int(getattr(res, "rowcount", 0) or 0)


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
    pruned = maybe_prune(db)
    key = ip_key(ip)
    db.add(AuthFailure(scope=scope, ip=key))
    _commit(db, pruned)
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
