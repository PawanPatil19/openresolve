"""Client registry and resolve policy, loaded from the clients file (`OPENRESOLVE_CLIENTS_FILE`).

The policy is deliberately shaped like an external policy-engine query: `authorize` takes
(subject=client, action=resolve, resource=(from, to), context=purpose) and returns a boolean,
so OPA or Cedar can replace it later without touching callers.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml

from openresolve.config import settings
from openresolve.models import ASSURANCE_RANK


@dataclass(frozen=True)
class Client:
    """A registered resolve consumer."""
    id: str
    purposes: frozenset[str]
    allow: frozenset[tuple[str, str]]  # (from_provider, to_provider)
    min_assurance: str = "A2"
    per_minute: int = 60
    dev_token: str | None = None
    events: bool = False  # may read the revocation feed `GET /v1/events`


class Authenticator(Protocol):
    """Maps a bearer credential to a client id.

    Production: verify a workload OIDC token (GitHub Actions OIDC, GKE workload identity):
    check signature against the issuer JWKS, `iss`, `aud`, `exp`, then map claims such as
    `sub` / `repository` (e.g. `repo:acme/api:ref:refs/heads/main`) to a client id.
    The MVP uses `DevTokenAuthenticator`, a static per-client `dev_token`.
    """

    def client_id_for(self, token: str) -> str | None: ...


class DevTokenAuthenticator:
    """MVP authenticator: constant-time comparison against each client's `dev_token`."""

    def __init__(self, clients: dict[str, Client]):
        self._tokens = [(c.dev_token.encode(), c.id) for c in clients.values() if c.dev_token]

    def client_id_for(self, token: str) -> str | None:
        presented = token.encode()
        found: str | None = None
        for expected, cid in self._tokens:  # no early exit: timing independent of position
            if hmac.compare_digest(presented, expected):
                found = cid
        return found


class ClientRegistry:
    """Registered clients plus the authenticator and the in-process policy."""

    def __init__(self, clients: list[Client], authenticator: Authenticator | None = None):
        self.clients: dict[str, Client] = {c.id: c for c in clients}
        self.authenticator: Authenticator = authenticator or DevTokenAuthenticator(self.clients)

    def get(self, client_id: str) -> Client | None:
        return self.clients.get(client_id)

    def authenticate(self, bearer_token: str | None) -> Client | None:
        """Return the client for a bearer token, or None."""
        if not bearer_token:
            return None
        cid = self.authenticator.client_id_for(bearer_token)
        return self.clients.get(cid) if cid else None

    def authorize(self, client: Client, from_provider: str, to_provider: str, purpose: str) -> bool:
        """May `client` resolve from_provider -> to_provider for `purpose`?"""
        return purpose in client.purposes and (from_provider, to_provider) in client.allow

    def may_read_events(self, client: Client) -> bool:
        """May `client` read the identity change feed (`GET /v1/events`)?"""
        return client.events


def _parse_bool(value: object, client_id: object, key: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"client {client_id!r}: {key} must be true or false")
    return value


def _parse_client(raw: dict) -> Client:
    min_a = str(raw.get("min_assurance", "A2"))
    if min_a not in ASSURANCE_RANK or min_a == "A0":
        raise ValueError(f"client {raw.get('id')!r}: invalid min_assurance {min_a!r}")
    return Client(
        id=str(raw["id"]),
        purposes=frozenset(raw.get("purposes") or []),
        allow=frozenset((str(p["from"]), str(p["to"])) for p in raw.get("allow") or []),
        min_assurance=min_a,
        per_minute=int((raw.get("quota") or {}).get("per_minute", 60)),
        dev_token=raw.get("dev_token"),
        events=_parse_bool(raw.get("events", False), raw.get("id"), "events"),
    )


def load_registry(path: Path | str | None = None) -> ClientRegistry:
    """Load clients.yaml into a registry."""
    data = yaml.safe_load(Path(path or settings.clients_file).read_text()) or {}
    return ClientRegistry([_parse_client(c) for c in data.get("clients") or []])


_registry: ClientRegistry | None = None


def get_registry() -> ClientRegistry:
    """Process-wide registry, loaded on first use."""
    global _registry
    if _registry is None:
        _registry = load_registry()
    return _registry


def set_registry(registry: ClientRegistry | None) -> None:
    """Replace (or with None, reset) the cached registry. For tests and hot reload."""
    global _registry
    _registry = registry
