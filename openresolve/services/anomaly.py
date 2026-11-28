"""Cheap enumeration signals over recent access_log rows, shown in the admin UI."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.models import AccessLog

MIN_CALLS = 20
MISS_RATIO = 0.5
SEQUENTIAL_RUN = 5


def _longest_run(numbers: set[int]) -> int:
    best = 0
    for n in numbers:
        if n - 1 not in numbers:
            length = 1
            while n + length in numbers:
                length += 1
            best = max(best, length)
    return best


def scan_signals(db: Session, window_minutes: int = 10, now: datetime | None = None) -> list[dict]:
    """Flag clients that look like they are enumerating subjects.

    - `high_miss_ratio`: >= 20 resolve calls with more than 50% miss/denied.
    - `sequential_subjects`: >= 5 consecutive numeric external ids looked up.
    """
    since = (now or datetime.now(timezone.utc)) - timedelta(minutes=window_minutes)
    rows = db.execute(select(AccessLog.client_id, AccessLog.subject_ref, AccessLog.result)
                      .where(AccessLog.occurred_at >= since)).all()
    calls: dict[str, int] = defaultdict(int)
    misses: dict[str, int] = defaultdict(int)
    ids: dict[str, set[int]] = defaultdict(set)
    for client_id, ref, result in rows:
        if result == "throttled":
            continue
        calls[client_id] += 1
        if result in ("miss", "denied"):
            misses[client_id] += 1
        ext = ref.rsplit(":", 1)[-1]
        if ext.isdigit():
            ids[client_id].add(int(ext))

    signals: list[dict] = []
    for client_id in sorted(calls):
        n, m = calls[client_id], misses[client_id]
        if n >= MIN_CALLS and m / n > MISS_RATIO:
            signals.append({"client_id": client_id, "signal": "high_miss_ratio", "calls": n,
                            "misses": m, "ratio": round(m / n, 2)})
        run = _longest_run(ids[client_id])
        if run >= SEQUENTIAL_RUN:
            signals.append({"client_id": client_id, "signal": "sequential_subjects", "calls": n,
                            "run_length": run})
    return signals
