"""Person lifecycle driven by the IdP (SCIM): upsert, suspend, reactivate, deprovision cascade."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.crypto import email_hmac, encrypt
from openresolve.models import Identity, Person, PersonStatus, PiiVault, Suggestion
from openresolve.services import audit
from openresolve.services.linking import LinkError, revoke_identity


def _primary_email(scim_user: dict) -> str | None:
    emails = scim_user.get("emails") or []
    primary = next((e for e in emails if e.get("primary")), emails[0] if emails else None)
    if primary and primary.get("value"):
        return primary["value"]
    user_name = scim_user.get("userName")
    return user_name if user_name and "@" in user_name else None


def _names(scim_user: dict) -> tuple[str, str]:
    name = scim_user.get("name") or {}
    return (name.get("givenName") or "").strip(), (name.get("familyName") or "").strip()


def display_label(given: str, family: str, fallback: str | None = None) -> str | None:
    """Non-sensitive UI label: given name + family initial, e.g. "Alice C."."""
    if given:
        return f"{given} {family[0].upper()}." if family else given
    return fallback


def scim_subject(scim_user: dict) -> str:
    subject = scim_user.get("externalId") or scim_user.get("id") or scim_user.get("userName")
    if not subject:
        raise LinkError("SCIM user needs externalId, id or userName")
    return str(subject)


def find_by_subject(db: Session, subject: str) -> Person | None:
    return db.scalars(select(Person).where(Person.idp_issuer == settings.idp_issuer,
                                           Person.idp_subject == subject)).first()


def upsert_person_from_scim(db: Session, scim_user: dict, *, actor: str = "system:scim",
                            person: Person | None = None) -> Person:
    """Create or update a person from a SCIM User resource. Full name/email go only to the PII vault."""
    subject = scim_subject(scim_user)
    person = person or find_by_subject(db, subject)
    given, family = _names(scim_user)
    created = person is None
    if person is None:
        person = Person(idp_issuer=settings.idp_issuer, idp_subject=subject, status=PersonStatus.active)
        db.add(person)
    else:
        person.idp_subject = subject
    if not given and scim_user.get("displayName"):
        given, _, rest = scim_user["displayName"].strip().partition(" ")
        family = family or rest
    person.display_name = display_label(given, family, person.display_name)
    db.flush()

    email = _primary_email(scim_user)
    full_name = " ".join(p for p in (given, family) if p) or scim_user.get("displayName")
    vault = db.get(PiiVault, person.person_id)
    if email:
        if vault is None:
            vault = PiiVault(person_id=person.person_id, email_hmac=email_hmac(email))
            db.add(vault)
        vault.email_hmac = email_hmac(email)
        vault.email_ciphertext = encrypt(email)
    if vault is not None and full_name:
        vault.name_ciphertext = encrypt(full_name)

    if created:
        audit.record_link_event(db, action="person_created", actor=actor, person_id=person.person_id)
        audit.emit(db, "person.created", {"person_id": person.person_id})
    return person


def _get(db: Session, person_id: str) -> Person:
    person = db.get(Person, person_id)
    if person is None:
        raise LinkError(f"unknown person {person_id}")
    return person


def _live_refs(db: Session, person_id: str) -> list[str]:
    live = db.scalars(select(Identity).where(Identity.person_id == person_id, Identity.revoked_at.is_(None)))
    return sorted(f"{i.provider}:{i.tenant}:{i.external_id}" for i in live)


def deprovision_person(db: Session, person_id: str, *, actor: str, reason: str | None) -> Person:
    """Offboarding cascade: revoke every link, dismiss open suggestions, emit person.deprovisioned."""
    person = _get(db, person_id)
    if person.status == PersonStatus.deprovisioned:
        return person
    person.status = PersonStatus.deprovisioned
    why = reason or "deprovisioned"
    live = db.scalars(select(Identity).where(Identity.person_id == person_id, Identity.revoked_at.is_(None)))
    revoked = [revoke_identity(db, i.identity_id, actor=actor, reason=f"deprovision: {why}")
               for i in list(live)]
    for s in db.scalars(select(Suggestion).where(Suggestion.person_id == person_id, Suggestion.status == "open")):
        s.status = "dismissed"
    audit.record_link_event(db, action="person_deprovisioned", actor=actor, person_id=person_id, reason=why)
    audit.emit(db, "person.deprovisioned", {
        "person_id": person_id,
        "revoked_identity_ids": [i.identity_id for i in revoked],
        # provider:tenant:external_id of every link this cascade revoked (served by GET /v1/events)
        "revoked_refs": [f"{i.provider}:{i.tenant}:{i.external_id}" for i in revoked],
    })
    return person


def suspend_person(db: Session, person_id: str, *, actor: str, reason: str | None) -> Person:
    """Suspended people are not resolvable, but their links are kept for reactivation."""
    person = _get(db, person_id)
    if person.status == PersonStatus.deprovisioned:
        raise LinkError("person is deprovisioned")
    if person.status != PersonStatus.suspended:
        person.status = PersonStatus.suspended
        audit.record_link_event(db, action="person_suspended", actor=actor, person_id=person_id, reason=reason)
        # refs: the links that stop resolving (served by GET /v1/events so caches drop them)
        audit.emit(db, "person.suspended", {"person_id": person_id, "refs": _live_refs(db, person_id)})
    return person


def reactivate_person(db: Session, person_id: str, *, actor: str, reason: str | None) -> Person:
    person = _get(db, person_id)
    if person.status == PersonStatus.deprovisioned:
        raise LinkError("deprovisioned people cannot be reactivated; provision a new account")
    if person.status != PersonStatus.active:
        person.status = PersonStatus.active
        audit.record_link_event(db, action="person_reactivated", actor=actor, person_id=person_id, reason=reason)
        # refs: the links that resolve again (lets caches drop stale "not found" answers)
        audit.emit(db, "person.reactivated", {"person_id": person_id, "refs": _live_refs(db, person_id)})
    return person


def apply_scim_active(db: Session, person: Person, active: bool | None, *, actor: str = "system:scim") -> Person:
    """Map SCIM ``active`` onto lifecycle: false -> deprovision, true -> reactivate (unless deprovisioned)."""
    if active is False and person.status != PersonStatus.deprovisioned:
        return deprovision_person(db, person.person_id, actor=actor, reason="SCIM active=false")
    if active is True and person.status == PersonStatus.suspended:
        return reactivate_person(db, person.person_id, actor=actor, reason="SCIM active=true")
    return person
