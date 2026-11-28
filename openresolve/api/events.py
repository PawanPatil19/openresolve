"""Identity change feed: `GET /v1/events`.

Read-only view of the transactional outbox, so consumers that cache resolve answers can drop them as
soon as a link changes. Only the affected refs are exposed: never person ids, names or emails.
Rows are not marked delivered (any number of consumers may read the feed, each with its own cursor).
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.api.public import PUBLIC_ERRORS, authenticated_client, not_found, throttle
from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import Identity, OutboxEvent
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry

router = APIRouter(prefix="/v1", tags=["Events"], responses=PUBLIC_ERRORS)

EventType = Literal["identity.linked", "identity.revoked", "person.deprovisioned", "person.suspended",
                    "person.reactivated"]
PUBLIC_TYPES: tuple[str, ...] = ("identity.linked", "identity.revoked", "person.deprovisioned",
                                 "person.suspended", "person.reactivated")
PERSON_TYPES = frozenset({"person.deprovisioned", "person.suspended", "person.reactivated"})
PURPOSE = "events"


class EventOut(BaseModel):
    id: int = Field(description="Increasing event id; ids are not contiguous and one id may appear in "
                                "several entries. Use the response's `next` as the following `after`.")
    type: EventType = Field(description="`identity.linked`: a link was created or upgraded. "
                                        "`identity.revoked`: a link was removed. "
                                        "`person.deprovisioned`: the person was offboarded; `refs` lists "
                                        "every link the cascade revoked. "
                                        "`person.suspended`: the person's links stop resolving (they are kept). "
                                        "`person.reactivated`: the suspended person's links resolve again.")
    refs: list[str] = Field(description="Affected accounts as `provider:tenant:external_id`.")
    occurred_at: str = Field(description="UTC timestamp (ISO 8601, `Z`).")


class EventsOut(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples": [{
        "events": [
            {"id": 41, "type": "identity.revoked", "refs": ["slack:T0ACME:U0ALICE"],
             "occurred_at": "2026-11-28T12:00:00Z"},
            {"id": 44, "type": "person.deprovisioned",
             "refs": ["github:acme:12345", "slack:T0ACME:U0BOB"], "occurred_at": "2026-11-28T12:01:30Z"},
        ],
        "next": 44,
    }]})
    events: list[EventOut]
    next: int = Field(description="Cursor for the next call (`after=next`). Equals `after` when there "
                                  "are no new events.")


def _ts(dt: datetime) -> str:
    dt = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ref(payload: dict) -> str:
    return f"{payload['provider']}:{payload['tenant']}:{payload['external_id']}"


def _refs(db: Session, ev: OutboxEvent) -> list[str]:
    payload = ev.payload or {}
    if ev.type not in PERSON_TYPES:
        return [_ref(payload)]
    if "refs" in payload:
        return list(payload["refs"])
    if ev.type != "person.deprovisioned":
        return []  # suspend/reactivate rows written before `refs` existed: nothing to serve
    if "revoked_refs" in payload:
        return list(payload["revoked_refs"])
    # Rows written before `revoked_refs` existed: look the revoked identities up.
    ids = payload.get("revoked_identity_ids") or []
    rows = db.scalars(select(Identity).where(Identity.identity_id.in_(ids))).all() if ids else []
    return sorted(f"{i.provider}:{i.tenant}:{i.external_id}" for i in rows)


def _provider(ref: str) -> str:
    return ref.split(":", 1)[0]


def _visible(client: Client, refs: list[str]) -> list[list[str]]:
    """The groups of `refs` this client may see, each to be served as one event.

    A ref is visible only if its provider appears (on either side) in one of the client's allowed
    (from, to) pairs. Refs stay grouped in one event only when they are connected through allowed pairs,
    so an event never reveals that two accounts belong to the same person unless the client could learn
    that by calling resolve; otherwise each connected group becomes its own event (same id).
    """
    providers = {p for pair in client.allow for p in pair}
    kept = [r for r in refs if _provider(r) in providers]
    linked = {frozenset(pair) for pair in client.allow}
    groups: list[list[str]] = []
    for ref in kept:
        touching = [g for g in groups if any(frozenset((_provider(ref), _provider(o))) in linked for o in g)]
        merged = [ref] + [r for g in touching for r in g]
        groups = [g for g in groups if g not in touching] + [merged]
    return [sorted(g) for g in sorted(groups, key=lambda g: min(g))]


def _settled(row: OutboxEvent, cutoff: datetime) -> bool:
    created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
    return created <= cutoff


@router.get("/events", response_model=EventsOut, summary="List identity change events",
            response_description="Events after the cursor, oldest first, and the next cursor.")
def list_events(
    after: int = Query(0, ge=0, description="Return events with `id` greater than this cursor."),
    limit: int = Query(100, ge=1, le=500, description="Maximum number of events to return."),
    client: Client = Depends(authenticated_client),
    db: Session = Depends(get_db),
):
    """Poll the feed of link changes, oldest first.

    Use it to invalidate cached resolve answers before their `fresh_until`: on `identity.revoked`,
    `person.deprovisioned` or `person.suspended`, drop every cached answer whose source or target is in
    `refs`; on `identity.linked` or `person.reactivated`, also drop cached "not found" answers for those
    providers. Only refs of providers in the client's allowed pairs are served, grouped only as far as
    the client could learn by resolving (see docs/api.md). Rows are served once they are
    `events_settle_seconds` old, so a late-committing transaction is not skipped by the cursor.
    Only clients with `events: true` in `clients.yaml` may call it; others get the uniform 404.
    Costs 1 quota unit per call and writes one `access_log` row with purpose `events`.
    Reading does not consume events: every consumer keeps its own cursor.
    """
    subject = f"events:after={after}"
    if (throttled := throttle(db, client, PURPOSE, [subject], cost=1)) is not None:
        return throttled
    if not get_registry().may_read_events(client):
        audit.record_access(db, client_id=client.id, purpose=PURPOSE, subject_ref=subject, result="denied")
        db.commit()
        return not_found()
    fetched = db.scalars(select(OutboxEvent)
                         .where(OutboxEvent.id > after, OutboxEvent.type.in_(PUBLIC_TYPES))
                         .order_by(OutboxEvent.id).limit(limit)).all()
    # Stop at the first row younger than the settle window: an older-id row may still be uncommitted.
    cutoff = datetime.now(UTC) - timedelta(seconds=settings.events_settle_seconds)
    rows = []
    for r in fetched:
        if not _settled(r, cutoff):
            break
        rows.append(r)
    events = [EventOut(id=r.id, type=r.type, refs=g, occurred_at=_ts(r.created_at))  # type: ignore[arg-type]
              for r in rows for g in _visible(client, _refs(db, r))]
    audit.record_access(db, client_id=client.id, purpose=PURPOSE, subject_ref=subject, result="hit")
    db.commit()
    return EventsOut(events=events, next=rows[-1].id if rows else after)
