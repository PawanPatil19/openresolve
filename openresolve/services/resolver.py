"""Scoped resolve: map one person's identity in provider A to their identity in provider B.

Every call writes one access_log row. A miss never says why (unknown, revoked, frozen,
inactive person, below assurance floor and policy denial all look the same to callers).
"""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.crypto import decrypt, email_hmac
from openresolve.models import ASSURANCE_RANK, Identity, IdentityState, PersonStatus, ProviderAccount
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry

_PART = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
_PROVIDER = re.compile(r"^[a-z][a-z0-9_\-]{0,31}$")

# Providers whose directory sync records a verified email (Google primaryEmail; Entra `mail`, members only).
EMAIL_PROVIDERS = frozenset({"google", "microsoft"})


@dataclass(frozen=True)
class SubjectRef:
    provider: str
    tenant: str
    external_id: str

    def __str__(self) -> str:
        return f"{self.provider}:{self.tenant}:{self.external_id}"


@dataclass(frozen=True)
class ResolveResult:
    ref: str            # e.g. slack:T0ACME:U0XYZ
    handle: str | None  # never an email address
    email: str | None   # verified directory email; only for clients with `email: true`
    assurance: str      # min(source link, target link)
    fresh_until: str    # ISO8601 Z; consumers may cache until then
    person_id: str      # for logging only; never returned over the API


def default_tenant(provider: str) -> str | None:
    """Default tenant for short refs: settings.<provider>_tenant (github_tenant, slack_tenant)."""
    value = getattr(settings, f"{provider}_tenant", None)
    return value if isinstance(value, str) and value else None


def parse_ref(ref: str) -> SubjectRef:
    """Parse `provider:tenant:external_id` or `provider:external_id`. Raises ValueError."""
    parts = ref.split(":")
    if len(parts) == 2:
        provider, external_id = parts
        tenant = default_tenant(provider)
        if tenant is None:
            raise ValueError("no default tenant for provider; use provider:tenant:external_id")
    elif len(parts) == 3:
        provider, tenant, external_id = parts
    else:
        raise ValueError("ref must be provider:tenant:external_id or provider:external_id")
    if not _PROVIDER.match(provider) or not _PART.match(tenant) or not _PART.match(external_id):
        raise ValueError("ref contains invalid characters")
    return SubjectRef(provider, tenant, external_id)


def effective_floor(client: Client, requested: str | None) -> str:
    """A request may raise the client's floor, never lower it."""
    if requested and ASSURANCE_RANK[requested] > ASSURANCE_RANK[client.min_assurance]:
        return requested
    return client.min_assurance


def _rank(identity: Identity) -> int:
    return ASSURANCE_RANK[identity.assurance.value]


def _ts(dt: datetime | None) -> float:
    if dt is None:
        return 0.0
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


def _usable(identity: Identity | None) -> bool:
    return identity is not None and identity.revoked_at is None and identity.state == IdentityState.active


def _looks_like_email(handle: str | None) -> bool:
    return handle is not None and "@" in handle


def verified_email(db: Session, identity: Identity) -> str | None:
    """The account's directory-verified email, or None.

    Sync keeps only an HMAC of the verified email (Google ``primaryEmail``; Entra ``mail`` of members,
    never guests or ``#EXT#`` accounts). So this returns a known address only when its HMAC matches:
    the account's handle (Google primary email, or a UPN equal to the mailbox), or the person's own
    IdP email. A UPN that differs from the mailbox, a guest, or an account sync never saw gives None.
    """
    if identity.provider not in EMAIL_PROVIDERS:
        return None
    acct = db.scalars(select(ProviderAccount).where(
        ProviderAccount.provider == identity.provider, ProviderAccount.tenant == identity.tenant,
        ProviderAccount.external_id == identity.external_id)).first()
    if acct is None or acct.deleted or acct.email_hmac is None:
        return None
    candidates = [identity.handle, acct.handle]
    pii = identity.person.pii
    if pii is not None and pii.email_ciphertext is not None:
        candidates.append(decrypt(pii.email_ciphertext))
    for cand in candidates:
        if (cand and _looks_like_email(cand) and "#EXT#" not in cand.upper()
                and hmac.compare_digest(email_hmac(cand), acct.email_hmac)):
            return cand.strip()
    return None


def public_handle(db: Session, identity: Identity, client: Client) -> tuple[str | None, str | None]:
    """(handle, email) to return to `client`.

    An email address is never sent as `handle` (any handle containing "@" becomes null; other handles,
    such as logins, usernames or account ids, are kept). `email` is the verified directory email of a
    Google or Microsoft account, and only for clients with `email: true` in the clients file.
    """
    handle = None if _looks_like_email(identity.handle) else identity.handle
    email = verified_email(db, identity) if client.email else None
    return handle, email


def _lookup(db: Session, src: SubjectRef, to_provider: str, floor: str) -> tuple[Identity, Identity] | None:
    source = db.scalars(select(Identity).where(
        Identity.provider == src.provider, Identity.tenant == src.tenant,
        Identity.external_id == src.external_id, Identity.revoked_at.is_(None),
    )).first()
    if source is None or not _usable(source) or source.person.status != PersonStatus.active:
        return None
    candidates = [i for i in source.person.identities
                  if i.provider == to_provider and _usable(i) and i is not source]
    if not candidates:
        return None
    target = max(candidates, key=lambda i: (_rank(i), _ts(i.verified_at)))
    if min(_rank(source), _rank(target)) < ASSURANCE_RANK[floor]:
        return None
    return source, target


def resolve(db: Session, client: Client, *, from_ref: str, to_provider: str, purpose: str,
            min_assurance: str | None, now: datetime | None = None) -> ResolveResult | None:
    """Resolve `from_ref` to the same person's `to_provider` identity, or None (uniform not-found).

    Logs `denied` (policy), `miss` or `hit` to access_log. Raises ValueError on a malformed ref.
    Does not commit.
    """
    src = parse_ref(from_ref)
    subject = str(src)
    if not get_registry().authorize(client, src.provider, to_provider, purpose):
        audit.record_access(db, client_id=client.id, purpose=purpose, subject_ref=subject, result="denied")
        return None
    found = _lookup(db, src, to_provider, effective_floor(client, min_assurance))
    if found is None:
        audit.record_access(db, client_id=client.id, purpose=purpose, subject_ref=subject, result="miss")
        return None
    source, target = found
    audit.record_access(db, client_id=client.id, purpose=purpose, subject_ref=subject,
                        result="hit", person_id=source.person_id)
    now = now or datetime.now(UTC)
    fresh = (now + timedelta(seconds=settings.resolve_ttl_seconds)).astimezone(UTC)
    handle, email = public_handle(db, target, client)
    return ResolveResult(
        ref=f"{target.provider}:{target.tenant}:{target.external_id}",
        handle=handle,
        email=email,
        assurance=min(source.assurance.value, target.assurance.value, key=ASSURANCE_RANK.__getitem__),
        fresh_until=fresh.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ"),
        person_id=source.person_id,
    )
