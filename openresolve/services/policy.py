"""Client registry and resolve policy, loaded from the clients file (`OPENRESOLVE_CLIENTS_FILE`).

The policy is deliberately shaped like an external policy-engine query: `authorize` takes
(subject=client, action=resolve, resource=(from, to), context=purpose) and returns a boolean,
so OPA or Cedar can replace it later without touching callers.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import yaml

from openresolve.auth.workload import OIDCAuthenticator, OIDCRule, looks_like_jwt, parse_rule
from openresolve.config import settings
from openresolve.models import ASSURANCE_RANK

if TYPE_CHECKING:
    import httpx


@dataclass(frozen=True)
class Client:
    """A registered resolve consumer."""
    id: str
    purposes: frozenset[str]
    allow: frozenset[tuple[str, str]]  # (from_provider, to_provider)
    min_assurance: str = "A2"
    per_minute: int = 60
    dev_token: str | None = None  # plain-text token, accepted only in dev mode
    events: bool = False  # may read the revocation feed `GET /v1/events`
    email: bool = False  # may see email addresses in resolve answers (the `email` field)
    # SHA-256 hex digests of the client's tokens. More than one lets you rotate without downtime:
    # add the new hash, roll the callers, then remove the old one.
    token_hashes: frozenset[str] = frozenset()
    # Workload OIDC: which tokens (e.g. GitHub Actions jobs) sign in as this client. See auth/workload.py.
    oidc: OIDCRule | None = None


def hash_token(token: str) -> str:
    """The value to put in `token_sha256` for a token (tokens are long random strings, so a plain
    SHA-256 is enough: there is nothing to brute-force, unlike a password)."""
    return hashlib.sha256(token.encode()).hexdigest()


class Authenticator(Protocol):
    """Maps a bearer credential to a client id, or None.

    The default is `CompositeAuthenticator`: workload OIDC tokens (`OIDCAuthenticator`) first, then
    hashed static tokens (`StaticTokenAuthenticator`).
    """

    def client_id_for(self, token: str) -> str | None: ...


class StaticTokenAuthenticator:
    """Bearer tokens checked against each client's `token_sha256` hashes, plus plain `dev_token`s in dev mode.

    The clients file holds only hashes, so it can live in Git. Comparison is constant-time over every
    candidate, with no early exit, so timing does not depend on which client matched.
    """

    def __init__(self, clients: dict[str, Client], *, allow_dev_tokens: bool | None = None):
        if allow_dev_tokens is None:
            allow_dev_tokens = settings.dev_mode
        self._hashes = [(h.encode(), c.id) for c in clients.values() for h in sorted(c.token_hashes)]
        self._dev = ([(c.dev_token.encode(), c.id) for c in clients.values() if c.dev_token]
                     if allow_dev_tokens else [])

    def client_id_for(self, token: str) -> str | None:
        presented_hash = hash_token(token).encode()
        presented = token.encode()
        found: str | None = None
        for expected, cid in self._hashes:
            if hmac.compare_digest(presented_hash, expected):
                found = cid
        for expected, cid in self._dev:
            if hmac.compare_digest(presented, expected):
                found = cid
        return found


class CompositeAuthenticator:
    """A bearer that looks like a JWT is checked as a workload OIDC token first. Anything else, or a JWT
    that no `oidc` rule accepts, is checked against the static tokens."""

    def __init__(self, oidc: Authenticator, static: Authenticator):
        self.oidc = oidc
        self.static = static

    def client_id_for(self, token: str) -> str | None:
        if looks_like_jwt(token):
            cid = self.oidc.client_id_for(token)
            if cid:
                return cid
        return self.static.client_id_for(token)


def _reject_shared_credentials(clients: list[Client]) -> None:
    """A token (or its hash) registered under two clients would log in as whichever was checked last."""
    owner: dict[str, str] = {}
    for c in clients:
        creds = [f"sha256:{h}" for h in c.token_hashes] + ([f"dev:{c.dev_token}"] if c.dev_token else [])
        for cred in creds:
            other = owner.setdefault(cred, c.id)
            if other != c.id:
                raise ValueError(f"clients {other!r} and {c.id!r} share a token; each client needs its own")


class ClientRegistry:
    """Registered clients plus the authenticator and the in-process policy."""

    def __init__(self, clients: list[Client], authenticator: Authenticator | None = None, *,
                 http: httpx.Client | None = None):
        """`http` fetches OIDC issuers' discovery documents and keys (default: the shared client)."""
        _reject_shared_credentials(clients)
        self.clients: dict[str, Client] = {c.id: c for c in clients}
        self.authenticator: Authenticator = authenticator or CompositeAuthenticator(
            OIDCAuthenticator([(c.id, c.oidc) for c in self.clients.values() if c.oidc], http=http),
            StaticTokenAuthenticator(self.clients))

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
        dev_token=_parse_dev_token(raw.get("dev_token"), raw.get("id")),
        events=_parse_bool(raw.get("events", False), raw.get("id"), "events"),
        email=_parse_bool(raw.get("email", False), raw.get("id"), "email"),
        token_hashes=_parse_hashes(raw.get("token_sha256"), raw.get("id")),
        oidc=None if raw.get("oidc") is None else parse_rule(raw["oidc"], raw.get("id")),
    )


def _parse_dev_token(value: object, client_id: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"client {client_id!r}: dev_token must be a non-empty string")
    return value


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _parse_hashes(value: object, client_id: object) -> frozenset[str]:
    if value is None:
        return frozenset()
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or not all(isinstance(h, str) and _SHA256_HEX.match(h) for h in items):
        raise ValueError(f"client {client_id!r}: token_sha256 must be a lowercase SHA-256 hex digest or a list of them "
                         "(generate one with: python -m openresolve.tokens)")
    return frozenset(items)


def check_registry_for_production(registry: ClientRegistry) -> None:
    """Outside dev mode, refuse plain-text `dev_token`s: the clients file is meant to live in Git."""
    if settings.dev_mode:
        return
    plain = sorted(c.id for c in registry.clients.values() if c.dev_token)
    if plain:
        raise RuntimeError(
            "Refusing to start: these clients use a plain-text dev_token, which is accepted only with "
            "OPENRESOLVE_DEV_MODE=1: " + ", ".join(plain) + ". Replace it with token_sha256 "
            "(generate one with: python -m openresolve.tokens).")


def load_registry(path: Path | str | None = None, *, http: httpx.Client | None = None) -> ClientRegistry:
    """Load clients.yaml into a registry. `http` is for fetching OIDC issuer keys (tests pass a fake)."""
    data = yaml.safe_load(Path(path or settings.clients_file).read_text()) or {}
    return ClientRegistry([_parse_client(c) for c in data.get("clients") or []], http=http)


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
