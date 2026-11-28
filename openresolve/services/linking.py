"""Identity linking: create, upgrade, revoke, conflicts and A0 suggestions.

Services never commit; the API layer (or seed/sync caller) commits.
"""
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openresolve.models import (
    ASSURANCE_RANK,
    Assurance,
    Conflict,
    Identity,
    IdentityState,
    LinkMethod,
    Person,
    PersonStatus,
    ProviderAccount,
    Suggestion,
    utcnow,
)
from openresolve.services import audit


class LinkError(Exception):
    """Invalid link request (missing justification, inactive person, unknown id...)."""


METHOD_ASSURANCE: dict[LinkMethod, Assurance] = {
    LinkMethod.provider_asserted: Assurance.A3,
    LinkMethod.self_claim_oauth: Assurance.A2,
    LinkMethod.admin_manual: Assurance.A1,
}

CONFLICT_DECISIONS = {"keep_existing", "award_claimant", "revoke_both"}


def assurance_for(method: LinkMethod) -> Assurance:
    return METHOD_ASSURANCE[LinkMethod(method)]


def _ref(identity: Identity) -> str:
    return f"{identity.provider}:{identity.tenant}:{identity.external_id}"


def _payload(identity: Identity, **extra) -> dict:
    return {"person_id": identity.person_id, "provider": identity.provider, "tenant": identity.tenant,
            "external_id": identity.external_id, "identity_id": identity.identity_id, **extra}


def _get_person(db: Session, person_id: str) -> Person:
    person = db.get(Person, person_id)
    if person is None:
        raise LinkError(f"unknown person {person_id}")
    return person


def active_link(db: Session, provider: str, tenant: str, external_id: str) -> Identity | None:
    """The single non-revoked (active or frozen) link for an external account, if any."""
    return db.scalars(select(Identity).where(
        Identity.provider == provider, Identity.tenant == tenant, Identity.external_id == external_id,
        Identity.revoked_at.is_(None))).first()


def link_identity(db: Session, *, person_id: str, provider: str, tenant: str, external_id: str,
                  handle: str | None, method: LinkMethod, actor: str,
                  reason: str | None = None) -> Identity | Conflict:
    """Link an external account to a person, or open a Conflict if someone else holds it."""
    method = LinkMethod(method)
    if method == LinkMethod.admin_manual and not (reason or "").strip():
        raise LinkError("admin_manual links require a justification (reason)")
    if not (provider and tenant and external_id):
        raise LinkError("provider, tenant and external_id are required")
    person = _get_person(db, person_id)
    if person.status != PersonStatus.active:
        raise LinkError(f"person {person_id} is {person.status.value}; cannot link")
    assurance = assurance_for(method)
    now = utcnow()
    existing = active_link(db, provider, tenant, external_id)

    if existing is not None and existing.person_id == person_id:
        existing.verified_at = now
        existing.last_seen_at = now
        if handle:
            existing.handle = handle
        if ASSURANCE_RANK[assurance.value] > ASSURANCE_RANK[existing.assurance.value]:
            old = existing.assurance.value
            existing.assurance, existing.link_method = assurance, method
            audit.record_link_event(db, action="upgraded", actor=actor, person_id=person_id,
                                    identity_id=existing.identity_id, reason=reason or f"{old} -> {assurance.value}")
            audit.notify_person(db, person_id, f"Your {provider} account {handle or external_id} "
                                               f"was upgraded to {assurance.value}.")
            audit.emit(db, "identity.linked", _payload(existing, assurance=assurance.value))
        return existing

    if existing is not None:
        return _open_conflict(db, existing, claimant=person, method=method, handle=handle, actor=actor,
                              reason=reason)

    identity = Identity(person_id=person_id, provider=provider, tenant=tenant, external_id=external_id,
                        handle=handle, link_method=method, assurance=assurance, state=IdentityState.active,
                        verified_at=now, last_seen_at=now)
    try:
        with db.begin_nested():  # savepoint: a concurrent insert trips uq_active_identity
            db.add(identity)
            db.flush()
    except IntegrityError:
        # Lost a race with another writer: the DB index is the source of truth. Treat it like any
        # other competing claim (or a same-person refresh) instead of failing with a 500.
        winner = active_link(db, provider, tenant, external_id)
        if winner is None:
            raise
        if winner.person_id == person_id:
            return winner
        return _open_conflict(db, winner, claimant=person, method=method, handle=handle, actor=actor,
                              reason=reason)
    audit.record_link_event(db, action="linked", actor=actor, person_id=person_id,
                            identity_id=identity.identity_id, reason=reason or f"{method.value} ({assurance.value})")
    audit.notify_person(db, person_id, f"Your {provider} account {handle or external_id} was linked "
                                       f"({assurance.value}, {method.value}).")
    audit.emit(db, "identity.linked", _payload(identity, assurance=assurance.value, method=method.value))
    return identity


def _open_conflict(db: Session, existing: Identity, *, claimant: Person, method: LinkMethod,
                   handle: str | None, actor: str, reason: str | None) -> Conflict:
    """Freeze the existing link and record the competing claim (never inserted as an Identity)."""
    dup = db.scalars(select(Conflict).where(
        Conflict.existing_identity_id == existing.identity_id, Conflict.claimant_person_id == claimant.person_id,
        Conflict.status == "open")).first()
    if dup is not None:
        return dup
    conflict = Conflict(provider=existing.provider, tenant=existing.tenant, external_id=existing.external_id,
                        existing_identity_id=existing.identity_id, claimant_person_id=claimant.person_id,
                        claimant_method=method.value, claimant_handle=handle, status="open")
    db.add(conflict)
    existing.state = IdentityState.frozen
    db.flush()
    why = f"claimed by {claimant.person_id} via {method.value}" + (f": {reason}" if reason else "")
    for pid in (existing.person_id, claimant.person_id):
        audit.record_link_event(db, action="conflict_frozen", actor=actor, person_id=pid,
                                identity_id=existing.identity_id, reason=why)
        audit.notify_person(db, pid, f"The {existing.provider} account {_ref(existing)} is claimed by two people "
                                     "and is frozen until an admin decides.")
    audit.emit(db, "identity.conflict", {**_payload(existing), "conflict_id": conflict.id,
                                         "claimant_person_id": claimant.person_id})
    return conflict


def revoke_identity(db: Session, identity_id: str, *, actor: str, reason: str | None) -> Identity:
    """Revoke a link (idempotent for already-revoked links)."""
    identity = db.get(Identity, identity_id)
    if identity is None:
        raise LinkError(f"unknown identity {identity_id}")
    if identity.revoked_at is not None:
        return identity
    identity.revoked_at = utcnow()
    identity.state = IdentityState.active  # freeze no longer meaningful once revoked
    audit.record_link_event(db, action="revoked", actor=actor, person_id=identity.person_id,
                            identity_id=identity.identity_id, reason=reason)
    audit.notify_person(db, identity.person_id,
                        f"Your {identity.provider} account {identity.handle or identity.external_id} was unlinked.")
    audit.emit(db, "identity.revoked", _payload(identity, reason=reason))
    return identity


def resolve_conflict(db: Session, conflict_id: int, *, decision: str, actor: str, reason: str) -> Conflict:
    """Admin decision on a frozen link: keep_existing | award_claimant | revoke_both."""
    if decision not in CONFLICT_DECISIONS:
        raise LinkError(f"decision must be one of {sorted(CONFLICT_DECISIONS)}")
    if not (reason or "").strip():
        raise LinkError("resolving a conflict requires a reason")
    conflict = db.get(Conflict, conflict_id)
    if conflict is None:
        raise LinkError(f"unknown conflict {conflict_id}")
    if conflict.status != "open":
        raise LinkError(f"conflict {conflict_id} is already {conflict.status}")
    existing = db.get(Identity, conflict.existing_identity_id)

    if decision == "keep_existing":
        others_open = db.scalars(select(Conflict.id).where(
            Conflict.existing_identity_id == conflict.existing_identity_id, Conflict.status == "open",
            Conflict.id != conflict.id)).first() is not None
        if existing is not None and existing.revoked_at is None and not others_open:
            # Stay frozen while another claimant's conflict on the same link is still undecided.
            existing.state = IdentityState.active
            audit.record_link_event(db, action="unfrozen", actor=actor, person_id=existing.person_id,
                                    identity_id=existing.identity_id, reason=reason)
            audit.notify_person(db, existing.person_id, f"Your {existing.provider} account link was confirmed.")
        audit.notify_person(db, conflict.claimant_person_id,
                            f"Your claim on {conflict.provider} account {conflict.external_id} was rejected.")
    else:
        if existing is not None:
            revoke_identity(db, existing.identity_id, actor=actor, reason=f"conflict {decision}: {reason}")
        if decision == "award_claimant":
            result = link_identity(db, person_id=conflict.claimant_person_id, provider=conflict.provider,
                                   tenant=conflict.tenant, external_id=conflict.external_id,
                                   handle=conflict.claimant_handle, method=LinkMethod(conflict.claimant_method),
                                   actor=actor, reason=f"conflict awarded: {reason}")
            if isinstance(result, Conflict):  # cannot happen: we just revoked the only live link
                raise LinkError("account still held by another link")
        else:
            audit.notify_person(db, conflict.claimant_person_id,
                                f"Your claim on {conflict.provider} account {conflict.external_id} was rejected.")
    conflict.status = "resolved"
    conflict.resolution = f"{decision}: {reason}"
    conflict.resolved_at = utcnow()
    return conflict


def accept_suggestion(db: Session, suggestion_id: int, *, actor: str, reason: str) -> Identity | Conflict:
    """Confirm an A0 suggestion; it becomes an A1 admin_manual link."""
    s = db.get(Suggestion, suggestion_id)
    if s is None:
        raise LinkError(f"unknown suggestion {suggestion_id}")
    if s.status != "open":
        raise LinkError(f"suggestion {suggestion_id} is already {s.status}")
    if not (reason or "").strip():
        raise LinkError("accepting a suggestion requires a reason")
    acct = db.scalars(select(ProviderAccount).where(
        ProviderAccount.provider == s.provider, ProviderAccount.tenant == s.tenant,
        ProviderAccount.external_id == s.external_id)).first()
    result = link_identity(db, person_id=s.person_id, provider=s.provider, tenant=s.tenant,
                           external_id=s.external_id, handle=acct.handle if acct else None,
                           method=LinkMethod.admin_manual, actor=actor, reason=reason)
    s.status = "accepted"
    return result


def dismiss_suggestion(db: Session, suggestion_id: int, *, actor: str, reason: str | None = None) -> Suggestion:
    s = db.get(Suggestion, suggestion_id)
    if s is None:
        raise LinkError(f"unknown suggestion {suggestion_id}")
    if s.status == "open":
        s.status = "dismissed"
        audit.record_link_event(db, action="suggestion_dismissed", actor=actor, person_id=s.person_id,
                                reason=reason or f"{s.provider}:{s.tenant}:{s.external_id}")
    return s


def unmapped_accounts(db: Session, provider: str | None = None) -> list[ProviderAccount]:
    """Provider accounts (not deleted, not bots) with no non-revoked link."""
    linked = select(Identity.identity_id).where(
        Identity.provider == ProviderAccount.provider, Identity.tenant == ProviderAccount.tenant,
        Identity.external_id == ProviderAccount.external_id, Identity.revoked_at.is_(None)).exists()
    q = select(ProviderAccount).where(ProviderAccount.deleted.is_(False), ProviderAccount.is_bot.is_(False), ~linked)
    if provider:
        q = q.where(ProviderAccount.provider == provider)
    return list(db.scalars(q.order_by(ProviderAccount.provider, ProviderAccount.handle)))


def unmapped_people(db: Session, provider: str) -> list[Person]:
    """Active people with no active (non-frozen, non-revoked) link for ``provider``."""
    has_link = select(Identity.identity_id).where(
        Identity.person_id == Person.person_id, Identity.provider == provider,
        Identity.revoked_at.is_(None), Identity.state == IdentityState.active).exists()
    q = select(Person).where(Person.status == PersonStatus.active, ~has_link).order_by(Person.display_name)
    return list(db.scalars(q))
