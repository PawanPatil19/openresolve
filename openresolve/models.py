"""Data model. Mirrors the Postgres schema in the design doc; portable to SQLite for local dev."""
import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Enum, ForeignKey, Index, Integer, LargeBinary, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from openresolve.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return str(uuid.uuid4())


class PersonStatus(enum.StrEnum):
    active = "active"
    suspended = "suspended"
    deprovisioned = "deprovisioned"


class LinkMethod(enum.StrEnum):
    provider_asserted = "provider_asserted"  # A3
    self_claim_oauth = "self_claim_oauth"    # A2
    admin_manual = "admin_manual"            # A1


class Assurance(enum.StrEnum):
    A1 = "A1"
    A2 = "A2"
    A3 = "A3"


ASSURANCE_RANK = {"A0": 0, "A1": 1, "A2": 2, "A3": 3}


class IdentityState(enum.StrEnum):
    active = "active"
    frozen = "frozen"  # conflict: excluded from resolve until an admin decides


class Person(Base):
    __tablename__ = "person"
    person_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    idp_issuer: Mapped[str] = mapped_column(String(255))
    idp_subject: Mapped[str] = mapped_column(String(255))
    # Non-sensitive display label for the admin UI (e.g. "Alice C."). Full name/email live in pii_vault.
    display_name: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[PersonStatus] = mapped_column(Enum(PersonStatus), default=PersonStatus.active)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    identities: Mapped[list["Identity"]] = relationship(back_populates="person")
    pii: Mapped["PiiVault | None"] = relationship(back_populates="person", uselist=False)

    __table_args__ = (Index("uq_person_idp", "idp_issuer", "idp_subject", unique=True),)


class Identity(Base):
    __tablename__ = "identity"
    identity_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    person_id: Mapped[str] = mapped_column(ForeignKey("person.person_id"))
    provider: Mapped[str] = mapped_column(String(32))     # github | slack | ...
    tenant: Mapped[str] = mapped_column(String(128))      # github org / slack team id
    external_id: Mapped[str] = mapped_column(String(128))  # immutable provider id
    handle: Mapped[str | None] = mapped_column(String(255))  # cached display login (mutable)
    link_method: Mapped[LinkMethod] = mapped_column(Enum(LinkMethod))
    assurance: Mapped[Assurance] = mapped_column(Enum(Assurance))
    state: Mapped[IdentityState] = mapped_column(Enum(IdentityState), default=IdentityState.active)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    person: Mapped[Person] = relationship(back_populates="identities")

    __table_args__ = (
        # One external account can belong to at most one non-revoked link (partial unique index).
        Index("uq_active_identity", "provider", "tenant", "external_id", unique=True,
              sqlite_where=text("revoked_at IS NULL"), postgresql_where=text("revoked_at IS NULL")),
        Index("ix_identity_lookup", "provider", "tenant", "external_id"),
        Index("ix_identity_person", "person_id"),
    )


class PiiVault(Base):
    __tablename__ = "pii_vault"
    person_id: Mapped[str] = mapped_column(ForeignKey("person.person_id"), primary_key=True)
    email_hmac: Mapped[bytes] = mapped_column(LargeBinary, index=True)
    email_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    name_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    person: Mapped[Person] = relationship(back_populates="pii")


class ProviderAccount(Base):
    """Last-seen snapshot of every account a provider syncer found (linked or not).

    Drives the *unmapped queue*: rows with no active identity link.
    """
    __tablename__ = "provider_account"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32))
    tenant: Mapped[str] = mapped_column(String(128))
    external_id: Mapped[str] = mapped_column(String(128))
    handle: Mapped[str | None] = mapped_column(String(255))
    email_hmac: Mapped[bytes | None] = mapped_column(LargeBinary)  # provider-verified email, hashed
    saml_name_id: Mapped[str | None] = mapped_column(String(255))  # github SAML external identity, if any
    display_name: Mapped[str | None] = mapped_column(String(255))
    is_bot: Mapped[bool] = mapped_column(default=False)
    deleted: Mapped[bool] = mapped_column(default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (Index("uq_provider_account", "provider", "tenant", "external_id", unique=True),)


class Suggestion(Base):
    """A0 heuristic match. Never a link; an admin or the person must confirm it."""
    __tablename__ = "suggestion"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    person_id: Mapped[str] = mapped_column(ForeignKey("person.person_id"))
    provider: Mapped[str] = mapped_column(String(32))
    tenant: Mapped[str] = mapped_column(String(128))
    external_id: Mapped[str] = mapped_column(String(128))
    score: Mapped[int] = mapped_column(Integer)  # 0-100
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | accepted | dismissed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Conflict(Base):
    """Same external account claimed by a second person.

    The unique index allows only one non-revoked link per external account, so the competing
    claim is NOT inserted; it is stored here, and the existing link is frozen until an admin decides.
    """
    __tablename__ = "conflict"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32))
    tenant: Mapped[str] = mapped_column(String(128))
    external_id: Mapped[str] = mapped_column(String(128))
    existing_identity_id: Mapped[str] = mapped_column(String(36))  # the link that was frozen
    claimant_person_id: Mapped[str] = mapped_column(ForeignKey("person.person_id"))
    claimant_method: Mapped[str] = mapped_column(String(32))  # LinkMethod value of the competing claim
    claimant_handle: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | resolved
    # resolution: keep_existing | award_claimant | revoke_both, plus admin reason
    resolution: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LinkEvent(Base):
    """Append-only audit of link changes."""
    __tablename__ = "link_event"
    event_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    identity_id: Mapped[str | None] = mapped_column(String(36))
    person_id: Mapped[str | None] = mapped_column(String(36), index=True)
    # linked | revoked | conflict_frozen | unfrozen | approved | person_* ...
    action: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(128))  # system:scim | system:sync | user:<id> | admin:<name>
    reason: Mapped[str | None] = mapped_column(Text)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AccessLog(Base):
    """Append-only record of every resolve call."""
    __tablename__ = "access_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    client_id: Mapped[str] = mapped_column(String(128), index=True)
    purpose: Mapped[str] = mapped_column(String(128))
    subject_ref: Mapped[str] = mapped_column(String(255))  # e.g. github:acme:12345
    person_id: Mapped[str | None] = mapped_column(String(36), index=True)  # resolved person (for "who resolved me")
    result: Mapped[str] = mapped_column(String(16))  # hit | miss | denied | throttled
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class OutboxEvent(Base):
    """Transactional outbox. A publisher (Pub/Sub, webhook) drains undelivered rows."""
    __tablename__ = "outbox_event"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(64))  # identity.linked | identity.revoked | person.deprovisioned
    payload: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuthFailure(Base):
    """One failed admin token attempt. Counted per client IP over a short window to rate-limit guessing.

    Kept in the database so every replica sees the same count. Old rows are pruned on write.
    """
    __tablename__ = "auth_failure"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope: Mapped[str] = mapped_column(String(32))  # "admin"
    ip: Mapped[str] = mapped_column(String(64))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (Index("ix_auth_failure_scope_ip_at", "scope", "ip", "occurred_at"),)


class UsedFlow(Base):
    """A single-use value (OIDC login state, link nonce) that has been used.

    Nothing is written when a flow starts: the value lives in a signed cookie. The callback inserts the
    value's hash here. The primary key lets that insert succeed once, on any replica; a duplicate key is
    a replay. Rows are kept until the value would have expired anyway, then pruned.
    """
    __tablename__ = "used_flow"
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256(kind, value)
    kind: Mapped[str] = mapped_column(String(32))
    used_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class WebSession(Base):
    """Server-side browser session (person ``/me`` or admin console). The cookie holds the signed id;
    only its hash is stored. Logout sets ``revoked_at``."""
    __tablename__ = "web_session"
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256(session id)
    kind: Mapped[str] = mapped_column(String(16))  # person | admin
    subject: Mapped[str] = mapped_column(String(255))  # person_id, or the admin actor
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_web_session_kind_subject", "kind", "subject"),)


class QuotaWindow(Base):
    """Units used by one client in one one-minute window. The limiter reads the previous window and
    increments the current one with a conditional UPDATE (sliding-window estimate)."""
    __tablename__ = "quota_window"
    client_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    window_start: Mapped[int] = mapped_column(Integer, primary_key=True)  # epoch seconds, multiple of 60
    n: Mapped[int] = mapped_column(Integer, default=0)
