"""Identity change feed: `GET /v1/events`.

Read-only view of the transactional outbox, so consumers that cache resolve answers can drop them as
soon as a link changes. Only the affected refs are exposed: never person ids, names or emails.
Rows are not marked delivered (any number of consumers may read the feed, each with its own cursor).
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.api.public import PUBLIC_ERRORS, authenticated_client, not_found, throttle
from openresolve.db import get_db
from openresolve.models import Identity, OutboxEvent
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry

router = APIRouter(prefix="/v1", tags=["Events"], responses=PUBLIC_ERRORS)

EventType = Literal["identity.linked", "identity.revoked", "person.deprovisioned"]
PUBLIC_TYPES: tuple[str, ...] = ("identity.linked", "identity.revoked", "person.deprovisioned")
PURPOSE = "events"


class EventOut(BaseModel):
    id: int = Field(description="Monotonic event id. Pass the largest one you processed as `after`.")
    type: EventType = Field(description="`identity.linked`: a link was created or upgraded. "
                                        "`identity.revoked`: a link was removed. "
                                        "`person.deprovisioned`: the person was offboarded; `refs` lists "
                                        "every link the cascade revoked.")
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
    if ev.type != "person.deprovisioned":
        return [_ref(payload)]
    if "revoked_refs" in payload:
        return list(payload["revoked_refs"])
    # Rows written before `revoked_refs` existed: look the revoked identities up.
    ids = payload.get("revoked_identity_ids") or []
    rows = db.scalars(select(Identity).where(Identity.identity_id.in_(ids))).all() if ids else []
    return sorted(f"{i.provider}:{i.tenant}:{i.external_id}" for i in rows)


@router.get("/events", response_model=EventsOut, summary="List identity change events",
            response_description="Events after the cursor, oldest first, and the next cursor.")
def list_events(
    after: int = Query(0, ge=0, description="Return events with `id` greater than this cursor."),
    limit: int = Query(100, ge=1, le=500, description="Maximum number of events to return."),
    client: Client = Depends(authenticated_client),
    db: Session = Depends(get_db),
):
    """Poll the feed of link changes, oldest first.

    Use it to invalidate cached resolve answers before their `fresh_until`: on `identity.revoked`
    or `person.deprovisioned`, drop every cached answer whose source or target is in `refs`.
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
    rows = db.scalars(select(OutboxEvent)
                      .where(OutboxEvent.id > after, OutboxEvent.type.in_(PUBLIC_TYPES))
                      .order_by(OutboxEvent.id).limit(limit)).all()
    events = [EventOut(id=r.id, type=r.type, refs=_refs(db, r), occurred_at=_ts(r.created_at))  # type: ignore[arg-type]
              for r in rows]
    audit.record_access(db, client_id=client.id, purpose=PURPOSE, subject_ref=subject, result="hit")
    db.commit()
    return EventsOut(events=events, next=rows[-1].id if rows else after)
