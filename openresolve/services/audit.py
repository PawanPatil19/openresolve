"""Append-only audit + outbox helpers. Call inside the caller's transaction; the caller commits."""
from sqlalchemy.orm import Session

from openresolve.models import AccessLog, LinkEvent, OutboxEvent


def record_link_event(db: Session, *, action: str, actor: str, person_id: str | None = None,
                      identity_id: str | None = None, reason: str | None = None) -> LinkEvent:
    ev = LinkEvent(action=action, actor=actor, person_id=person_id, identity_id=identity_id, reason=reason)
    db.add(ev)
    return ev


def record_access(db: Session, *, client_id: str, purpose: str, subject_ref: str, result: str,
                  person_id: str | None = None) -> AccessLog:
    row = AccessLog(client_id=client_id, purpose=purpose, subject_ref=subject_ref, result=result, person_id=person_id)
    db.add(row)
    return row


def emit(db: Session, type_: str, payload: dict) -> OutboxEvent:
    ev = OutboxEvent(type=type_, payload=payload)
    db.add(ev)
    return ev


def notify_person(db: Session, person_id: str, message: str) -> None:
    """Design rule: the person is notified on every change to their links.

    MVP: written to the outbox as `person.notify`; a Slack DM worker can consume it.
    """
    emit(db, "person.notify", {"person_id": person_id, "message": message})
