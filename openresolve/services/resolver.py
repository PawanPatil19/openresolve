"""Scoped resolve: map one person's identity in provider A to their identity in provider B.

Every call writes one access_log row. A miss never says why (unknown, revoked, frozen,
inactive person, below assurance floor and policy denial all look the same to callers).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.models import ASSURANCE_RANK, Identity, IdentityState, PersonStatus
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry

_PART = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
_PROVIDER = re.compile(r"^[a-z][a-z0-9_\-]{0,31}$")

# Providers whose handle is the person's email address (Google primaryEmail, Microsoft UPN).
EMAIL_HANDLE_PROVIDERS = frozenset({"google", "microsoft"})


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
    email: str | None   # only for clients with `email: true`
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


def _is_email(provider: str, handle: str | None) -> bool:
    return provider in EMAIL_HANDLE_PROVIDERS or (handle is not None and "@" in handle)


def public_handle(identity: Identity, client: Client) -> tuple[str | None, str | None]:
    """(handle, email) to return to `client`.

    An email address is never sent as `handle`. For Google and Microsoft accounts it goes in `email`,
    and only when the client has `email: true` in the clients file. An email-looking handle on any
    other provider (for example typed in by an admin) is dropped, not passed on as an email.
    """
    handle = identity.handle
    if not _is_email(identity.provider, handle):
        return handle, None
    allowed = client.email and identity.provider in EMAIL_HANDLE_PROVIDERS and handle is not None and "@" in handle
    return None, (handle if allowed else None)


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
    handle, email = public_handle(target, client)
    return ResolveResult(
        ref=f"{target.provider}:{target.tenant}:{target.external_id}",
        handle=handle,
        email=email,
        assurance=min(source.assurance.value, target.assurance.value, key=ASSURANCE_RANK.__getitem__),
        fresh_until=fresh.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ"),
        person_id=source.person_id,
    )
