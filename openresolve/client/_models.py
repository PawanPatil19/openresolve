"""Typed values returned by the client: `Resolution`, `Assurance` and `RevocationEvent`."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

__all__ = ["Assurance", "AssuranceLike", "EventType", "Resolution", "RevocationEvent",
           "parse_assurance", "parse_event", "parse_resolution", "parse_timestamp", "split_ref"]

_RANK = {"A1": 1, "A2": 2, "A3": 3}


class Assurance(StrEnum):
    """How strongly the two accounts are known to belong to the same person. Ordered A1 < A2 < A3.

    - A1: linked manually by an administrator.
    - A2: claimed by the person and proven over OAuth.
    - A3: asserted by the provider itself (SSO / SCIM / IdP-managed account).

    A `Resolution`'s assurance is the weaker of the two links that produced it. Members compare by
    rank and also accept the plain strings ``"A1"``, ``"A2"`` and ``"A3"``.
    """

    A1 = "A1"
    A2 = "A2"
    A3 = "A3"

    @property
    def rank(self) -> int:
        return _RANK[self.value]

    def _other_rank(self, other: object) -> int | None:
        if isinstance(other, str) and other in _RANK:
            return _RANK[other]
        return None

    def __lt__(self, other: object) -> bool:
        r = self._other_rank(other)
        if r is None:
            return NotImplemented
        return self.rank < r

    def __le__(self, other: object) -> bool:
        r = self._other_rank(other)
        if r is None:
            return NotImplemented
        return self.rank <= r

    def __gt__(self, other: object) -> bool:
        r = self._other_rank(other)
        if r is None:
            return NotImplemented
        return self.rank > r

    def __ge__(self, other: object) -> bool:
        r = self._other_rank(other)
        if r is None:
            return NotImplemented
        return self.rank >= r


AssuranceLike = Assurance | Literal["A1", "A2", "A3"]
EventType = Literal["identity.revoked", "person.deprovisioned", "person.suspended", "identity.linked",
                    "person.reactivated"]


def parse_assurance(value: AssuranceLike | str | None) -> Assurance | None:
    """`"A2"` -> `Assurance.A2`; None stays None. Raises ValueError for anything else."""
    if value is None:
        return None
    try:
        return Assurance(value)
    except ValueError:
        raise ValueError(f"assurance must be one of A1, A2, A3 (got {value!r})") from None


def parse_timestamp(value: str) -> datetime:
    """Parse the server's ISO 8601 timestamps (`2026-01-01T12:00:00Z`) into an aware UTC datetime."""
    dt = datetime.fromisoformat(value.replace("Z", "+00:00") if value.endswith("Z") else value)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def split_ref(ref: str) -> tuple[str, str | None, str]:
    """`provider:tenant:external_id` -> (provider, tenant, external_id); a short
    `provider:external_id` ref has tenant None (the server fills in its default tenant)."""
    parts = ref.split(":", 2)
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], None, parts[1]
    raise ValueError(f"not a ref (want provider:tenant:external_id or provider:external_id): {ref!r}")


@dataclass(frozen=True, slots=True)
class Resolution:
    """The same person's account in the target tool.

    `ref` is the stable, immutable identifier (`slack:T0ACME:U0XYZ`); address people by
    `external_id`, never by `handle`, which is display-only and can change or be reused.
    `handle` is never an email address. `email` is set only when the server lets this client see
    emails (`email: true` in its clients file) and the account's handle is an email.
    """

    ref: str
    provider: str
    tenant: str | None
    external_id: str
    handle: str | None
    assurance: Assurance
    fresh_until: datetime  # aware UTC; the server guarantees the answer until then
    email: str | None = None

    def is_fresh(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) < self.fresh_until


@dataclass(frozen=True, slots=True)
class RevocationEvent:
    """One entry of the `GET /v1/events` feed. `refs` are the identities whose cached answers are now stale.

    Ids increase but are not contiguous, and one id may appear in several entries; never infer gaps.
    """

    id: int
    type: str  # one of EventType; kept as str so new server event types do not break old clients
    refs: tuple[str, ...]
    occurred_at: datetime


def parse_resolution(data: Any) -> Resolution:
    """Build a `Resolution` from one resolve response body. Raises ValueError on an unexpected shape."""
    if not isinstance(data, dict):
        raise ValueError("resolution must be a JSON object")
    try:
        ref = str(data["ref"])
        provider, tenant, external_id = split_ref(ref)
        handle = data.get("handle")
        email = data.get("email")
        assurance = parse_assurance(str(data["assurance"]))
        fresh_until = parse_timestamp(str(data["fresh_until"]))
    except (KeyError, TypeError) as exc:
        raise ValueError(f"malformed resolution: {exc}") from None
    assert assurance is not None
    return Resolution(ref=ref, provider=provider, tenant=tenant, external_id=external_id,
                      handle=None if handle is None else str(handle), assurance=assurance,
                      fresh_until=fresh_until, email=None if email is None else str(email))


def parse_event(data: Any) -> RevocationEvent:
    """Build a `RevocationEvent` from one item of the events feed. Raises ValueError on an unexpected shape."""
    if not isinstance(data, dict):
        raise ValueError("event must be a JSON object")
    try:
        refs = data.get("refs") or []
        return RevocationEvent(id=int(data["id"]), type=str(data["type"]),
                               refs=tuple(str(r) for r in refs),
                               occurred_at=parse_timestamp(str(data["occurred_at"])))
    except (KeyError, TypeError) as exc:
        raise ValueError(f"malformed event: {exc}") from None
