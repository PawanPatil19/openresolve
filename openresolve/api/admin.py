"""Admin JSON API: people, links, queues, conflicts, suggestions, sync, audit.

Auth: ``Authorization: Bearer <OPENRESOLVE_ADMIN_TOKEN>``. This is the break-glass and automation path;
people use the console at ``/admin`` with SSO. Actions are recorded with actor ``admin:token``.
Failed bearer attempts count toward the per-IP admin failure limit (429 once used up).
"""
import hmac
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import (
    AccessLog,
    Conflict,
    Identity,
    LinkEvent,
    LinkMethod,
    Person,
    PersonStatus,
    ProviderAccount,
    Suggestion,
)
from openresolve.services import lifecycle, linking, sync
from openresolve.services.linking import LinkError
from openresolve.services.shared_state import client_ip, record_login_failure

TOKEN_ACTOR = "admin:token"


def require_admin(request: Request, authorization: str | None = Header(default=None),
                  db: Session = Depends(get_db)) -> str:
    """Check the admin bearer token and return the audit actor.

    A valid token always gets through, so nobody can lock out the break-glass path. Only failures are
    counted per client IP, and only failures over the budget get 429.
    """
    expected = f"Bearer {settings.admin_token}"
    if authorization and hmac.compare_digest(authorization.encode(), expected.encode()):
        return TOKEN_ACTOR
    wait = record_login_failure(db, client_ip(request))
    if wait:
        raise HTTPException(status_code=429, detail="too many failed admin attempts",
                            headers={"Retry-After": str(wait)})
    raise HTTPException(status_code=401, detail="invalid admin token")


router = APIRouter(prefix="/admin/api", tags=["admin"], dependencies=[Depends(require_admin)])


# ---------- request bodies ----------

class LinkIn(BaseModel):
    provider: str
    tenant: str | None = None
    external_id: str
    handle: str | None = None
    reason: str


class ReasonIn(BaseModel):
    reason: str | None = None


class ResolveConflictIn(BaseModel):
    decision: str
    reason: str


class RevokeSessionsIn(BaseModel):
    actor: str | None = None  # e.g. "admin:kim@acme.example"; omit to end every admin console session


# ---------- serializers ----------

def _ts(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


def person_out(p: Person) -> dict:
    return {"person_id": p.person_id, "display_name": p.display_name, "status": p.status.value,
            "idp_issuer": p.idp_issuer, "idp_subject": p.idp_subject,
            "created_at": _ts(p.created_at), "updated_at": _ts(p.updated_at)}


def identity_out(i: Identity) -> dict:
    return {"identity_id": i.identity_id, "person_id": i.person_id, "provider": i.provider, "tenant": i.tenant,
            "external_id": i.external_id, "handle": i.handle, "link_method": i.link_method.value,
            "assurance": i.assurance.value, "state": i.state.value, "verified_at": _ts(i.verified_at),
            "last_seen_at": _ts(i.last_seen_at), "revoked_at": _ts(i.revoked_at)}


def event_out(e: LinkEvent) -> dict:
    return {"event_id": e.event_id, "identity_id": e.identity_id, "person_id": e.person_id, "action": e.action,
            "actor": e.actor, "reason": e.reason, "occurred_at": _ts(e.occurred_at)}


def access_out(a: AccessLog) -> dict:
    return {"id": a.id, "client_id": a.client_id, "purpose": a.purpose, "subject_ref": a.subject_ref,
            "person_id": a.person_id, "result": a.result, "occurred_at": _ts(a.occurred_at)}


def account_out(a: ProviderAccount) -> dict:
    return {"id": a.id, "provider": a.provider, "tenant": a.tenant, "external_id": a.external_id,
            "handle": a.handle, "display_name": a.display_name, "has_saml_identity": a.saml_name_id is not None,
            "has_verified_email": a.email_hmac is not None, "first_seen_at": _ts(a.first_seen_at),
            "last_seen_at": _ts(a.last_seen_at)}


def conflict_out(c: Conflict, db: Session) -> dict:
    existing = db.get(Identity, c.existing_identity_id)
    return {"id": c.id, "provider": c.provider, "tenant": c.tenant, "external_id": c.external_id,
            "existing_identity": identity_out(existing) if existing else None,
            "claimant_person_id": c.claimant_person_id, "claimant_method": c.claimant_method,
            "claimant_handle": c.claimant_handle, "status": c.status, "resolution": c.resolution,
            "created_at": _ts(c.created_at), "resolved_at": _ts(c.resolved_at)}


def suggestion_out(s: Suggestion) -> dict:
    return {"id": s.id, "person_id": s.person_id, "provider": s.provider, "tenant": s.tenant,
            "external_id": s.external_id, "score": s.score, "reason": s.reason, "status": s.status,
            "created_at": _ts(s.created_at)}


def link_result_out(result: Identity | Conflict, db: Session) -> dict:
    if isinstance(result, Conflict):
        return {"result": "conflict", "conflict": conflict_out(result, db)}
    return {"result": "linked", "identity": identity_out(result)}


def _person_or_404(db: Session, person_id: str) -> Person:
    p = db.get(Person, person_id)
    if p is None:
        raise HTTPException(status_code=404, detail="person not found")
    return p


def _tenant_for(provider: str, tenant: str | None) -> str:
    if tenant:
        return tenant
    defaults = {"github": settings.github_tenant, "slack": settings.slack_tenant}
    if provider not in defaults:
        raise HTTPException(status_code=400, detail=f"tenant required for provider {provider}")
    return defaults[provider]


def _bad(e: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(e))


# ---------- people ----------

@router.get("/people")
def list_people(status: PersonStatus | None = None, q: str | None = None,
                limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0),
                db: Session = Depends(get_db)):
    stmt = select(Person)
    if status:
        stmt = stmt.where(Person.status == status)
    if q:
        stmt = stmt.where(Person.display_name.ilike(f"%{q}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    people = db.scalars(stmt.order_by(Person.display_name).limit(limit).offset(offset)).all()
    counts = dict(db.execute(select(Identity.person_id, func.count()).where(Identity.revoked_at.is_(None))
                             .group_by(Identity.person_id)).all())
    return {"total": total, "items": [{**person_out(p), "active_links": counts.get(p.person_id, 0)}
                                      for p in people]}


@router.get("/people/{person_id}")
def get_person(person_id: str, db: Session = Depends(get_db)):
    p = _person_or_404(db, person_id)
    identities = db.scalars(select(Identity).where(Identity.person_id == person_id)
                            .order_by(Identity.revoked_at.is_not(None), Identity.provider)).all()
    events = db.scalars(select(LinkEvent).where(LinkEvent.person_id == person_id)
                        .order_by(LinkEvent.event_id.desc()).limit(50)).all()
    access = db.scalars(select(AccessLog).where(AccessLog.person_id == person_id)
                        .order_by(AccessLog.id.desc()).limit(50)).all()
    suggestions = db.scalars(select(Suggestion).where(Suggestion.person_id == person_id)).all()
    return {**person_out(p), "identities": [identity_out(i) for i in identities],
            "link_events": [event_out(e) for e in events], "resolved_by": [access_out(a) for a in access],
            "suggestions": [suggestion_out(s) for s in suggestions]}


@router.post("/people/{person_id}/links")
def admin_link(person_id: str, body: LinkIn, db: Session = Depends(get_db), actor: str = Depends(require_admin)):
    _person_or_404(db, person_id)
    try:
        result = linking.link_identity(db, person_id=person_id, provider=body.provider,
                                       tenant=_tenant_for(body.provider, body.tenant), external_id=body.external_id,
                                       handle=body.handle, method=LinkMethod.admin_manual, actor=actor,
                                       reason=body.reason)
    except LinkError as e:
        raise _bad(e) from e
    db.commit()
    return link_result_out(result, db)


@router.post("/people/{person_id}/deprovision")
def admin_deprovision(person_id: str, body: ReasonIn, db: Session = Depends(get_db),
                      actor: str = Depends(require_admin)):
    _person_or_404(db, person_id)
    if not (body.reason or "").strip():
        raise HTTPException(status_code=400, detail="reason required")
    p = lifecycle.deprovision_person(db, person_id, actor=actor, reason=body.reason)
    db.commit()
    return person_out(p)


@router.post("/identities/{identity_id}/revoke")
def admin_revoke(identity_id: str, body: ReasonIn, db: Session = Depends(get_db), actor: str = Depends(require_admin)):
    if db.get(Identity, identity_id) is None:
        raise HTTPException(status_code=404, detail="identity not found")
    if not (body.reason or "").strip():
        raise HTTPException(status_code=400, detail="reason required")
    ident = linking.revoke_identity(db, identity_id, actor=actor, reason=body.reason)
    db.commit()
    return identity_out(ident)


# ---------- queues ----------

@router.get("/queues/unmapped")
def queue_unmapped(provider: str | None = None, db: Session = Depends(get_db)):
    accounts = linking.unmapped_accounts(db, provider)
    out: dict = {"accounts": [account_out(a) for a in accounts]}
    providers = [provider] if provider else ["github", "slack"]
    out["people_without_link"] = {p: [person_out(x) for x in linking.unmapped_people(db, p)] for p in providers}
    return out


@router.get("/queues/conflicts")
def queue_conflicts(status: str = "open", db: Session = Depends(get_db)):
    stmt = select(Conflict).order_by(Conflict.id.desc())
    if status != "all":
        stmt = stmt.where(Conflict.status == status)
    return {"items": [conflict_out(c, db) for c in db.scalars(stmt)]}


@router.post("/conflicts/{conflict_id}/resolve")
def resolve_conflict(conflict_id: int, body: ResolveConflictIn, db: Session = Depends(get_db),
                     actor: str = Depends(require_admin)):
    if db.get(Conflict, conflict_id) is None:
        raise HTTPException(status_code=404, detail="conflict not found")
    try:
        c = linking.resolve_conflict(db, conflict_id, decision=body.decision, actor=actor, reason=body.reason)
    except LinkError as e:
        raise _bad(e) from e
    db.commit()
    return conflict_out(c, db)


# ---------- suggestions ----------

@router.get("/suggestions")
def list_suggestions(status: str = "open", db: Session = Depends(get_db)):
    stmt = select(Suggestion).order_by(Suggestion.score.desc(), Suggestion.id)
    if status != "all":
        stmt = stmt.where(Suggestion.status == status)
    return {"items": [suggestion_out(s) for s in db.scalars(stmt)]}


@router.post("/suggestions/{suggestion_id}/accept")
def accept_suggestion(suggestion_id: int, body: ReasonIn, db: Session = Depends(get_db),
                      actor: str = Depends(require_admin)):
    if db.get(Suggestion, suggestion_id) is None:
        raise HTTPException(status_code=404, detail="suggestion not found")
    try:
        result = linking.accept_suggestion(db, suggestion_id, actor=actor, reason=body.reason or "")
    except LinkError as e:
        raise _bad(e) from e
    db.commit()
    return link_result_out(result, db)


@router.post("/suggestions/{suggestion_id}/dismiss")
def dismiss_suggestion(suggestion_id: int, body: ReasonIn | None = None, db: Session = Depends(get_db),
                       actor: str = Depends(require_admin)):
    if db.get(Suggestion, suggestion_id) is None:
        raise HTTPException(status_code=404, detail="suggestion not found")
    s = linking.dismiss_suggestion(db, suggestion_id, actor=actor, reason=body.reason if body else None)
    db.commit()
    return suggestion_out(s)


# ---------- sync + audit ----------

@router.post("/sync")
def trigger_sync(provider: str | None = None, db: Session = Depends(get_db)):
    try:
        stats = sync.run_sync(db, provider)
    except ValueError as e:
        raise _bad(e) from e
    db.commit()
    return stats


def _page(limit: int, offset: int, total: int, items: list) -> dict:
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/audit/links")
def audit_links(person_id: str | None = None, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                db: Session = Depends(get_db)):
    stmt = select(LinkEvent)
    if person_id:
        stmt = stmt.where(LinkEvent.person_id == person_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(LinkEvent.event_id.desc()).limit(limit).offset(offset)).all()
    return _page(limit, offset, total, [event_out(e) for e in rows])


@router.get("/audit/access")
def audit_access(client_id: str | None = None, person_id: str | None = None,
                 limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AccessLog)
    if client_id:
        stmt = stmt.where(AccessLog.client_id == client_id)
    if person_id:
        stmt = stmt.where(AccessLog.person_id == person_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(AccessLog.id.desc()).limit(limit).offset(offset)).all()
    return _page(limit, offset, total, [access_out(a) for a in rows])


# ---------- admin console sessions ----------

@router.post("/sessions/revoke")
def revoke_admin_sessions(body: RevokeSessionsIn, db: Session = Depends(get_db)):
    """End admin console sessions at once, on every replica (someone left the admin group, say)."""
    from openresolve.services.shared_state import revoke_sessions
    return {"revoked": revoke_sessions(db, "admin", body.actor)}
