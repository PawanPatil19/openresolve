"""Workload identity: a CI job or service signs in with its OIDC token instead of a static secret.

A client in the clients file can carry an ``oidc`` block::

    - id: ci-notifier
      oidc:
        issuer: https://token.actions.githubusercontent.com
        audience: https://openresolve.example.com   # unique to this deployment
        claims:                      # all must match; each value is an fnmatch-style glob
          repository_owner_id: "123456789"           # gh api orgs/<org> --jq .id
          repository: "acme/*"
          ref: refs/heads/main

Claim values are globs: ``*``, ``?`` and ``[...]`` are wildcards. To match one of those characters
literally, wrap it in brackets: ``[*]``, ``[?]``, ``[[]``. For GitHub's issuer an exact, numeric
``repository_owner_id`` is required: owner logins can be renamed and then registered by someone else.

A bearer token that looks like a JWT is verified against the issuer's keys (discovery + JWKS, RS256 /
ES256 only), with ``iss`` exact, ``aud``, ``exp``, ``nbf`` and ``iat`` checked. The token then belongs to
the one client whose rule matches. No match, or more than one, means no client.
"""
from __future__ import annotations

import fnmatch
import logging
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
import jwt

from openresolve.auth.oidc import ALLOWED_ALGS, LEEWAY_SECONDS, OIDCError, discover, http_client, signing_key

log = logging.getLogger(__name__)

GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"
# An unknown `kid` refetches the issuer's JWKS at most this often, so forged tokens cannot make us hammer it.
JWKS_REFETCH_MIN_AGE = 60
# After a failed discovery or JWKS fetch, refuse tokens from that issuer for this long without trying again,
# so a failing issuer does not cost every unauthenticated request a fresh (slow) outbound fetch.
FETCH_FAILURE_TTL = 30
# Claims the verifier already checks; matching on them in `claims` would be confusing or meaningless.
_RESERVED = frozenset({"iss", "aud", "exp", "nbf", "iat"})
_NUMERIC = re.compile(r"^[0-9]+$")
_JWT_SHAPE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


@dataclass(frozen=True)
class OIDCRule:
    """Which workload tokens belong to a client."""
    issuer: str
    audience: str
    claims: tuple[tuple[str, str], ...]  # (claim name, fnmatch glob), all must match

    def matches(self, claims: dict) -> bool:
        if claims.get("iss") != self.issuer:
            return False
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if self.audience not in audiences:
            return False
        for name, pattern in self.claims:
            value = claims.get(name)
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return False
            if not fnmatch.fnmatchcase(str(value), pattern):
                return False
        return True


def is_github_actions(issuer: str) -> bool:
    """GitHub's issuer, or an enterprise's custom one under it (`.../<enterprise>`)."""
    return issuer == GITHUB_ACTIONS_ISSUER or issuer.startswith(GITHUB_ACTIONS_ISSUER + "/")


def parse_rule(raw: object, client_id: object) -> OIDCRule:
    """Validate a client's `oidc` block. Raises ValueError with a message naming the client."""
    def bad(msg: str) -> ValueError:
        return ValueError(f"client {client_id!r}: oidc {msg}")

    if not isinstance(raw, dict):
        raise bad("must be a mapping with issuer, audience and claims")
    unknown = set(raw) - {"issuer", "audience", "claims"}
    if unknown:
        raise bad(f"has unknown keys: {', '.join(sorted(map(str, unknown)))}")
    issuer = raw.get("issuer")
    if not isinstance(issuer, str):
        raise bad("issuer must be an https URL")
    parts = urlsplit(issuer)
    if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment:
        raise bad("issuer must be an https URL with no query or fragment")
    audience = raw.get("audience")
    if not isinstance(audience, str) or not audience.strip():
        raise bad("audience must be a non-empty string")
    claims = raw.get("claims")
    if not isinstance(claims, dict) or not claims:
        raise bad("claims must list at least one claim to match, so one issuer cannot sign in "
                  "every workload it serves")
    pairs: list[tuple[str, str]] = []
    for name, value in claims.items():
        if not isinstance(name, str) or not name:
            raise bad("claim names must be non-empty strings")
        if name in _RESERVED:
            raise bad(f"claim {name!r} is checked already; match on other claims")
        if not isinstance(value, str) or not value:
            raise bad(f"claim {name!r} must be a non-empty string (quote numbers, e.g. \"123\")")
        pairs.append((name, value))
    if is_github_actions(issuer):
        owner_id = dict(pairs).get("repository_owner_id")
        if owner_id is None or not _NUMERIC.match(owner_id):
            raise bad("for GitHub Actions needs repository_owner_id, the owner's exact numeric id "
                      "(find it with: gh api orgs/<org> --jq .id). Without it any repository on GitHub could "
                      "sign in, and owner logins can be renamed and taken over")
    return OIDCRule(issuer=issuer, audience=audience, claims=tuple(sorted(pairs)))


def looks_like_jwt(token: str) -> bool:
    return bool(_JWT_SHAPE.match(token))


class OIDCAuthenticator:
    """Maps a verified workload OIDC token to the one client whose `oidc` rule matches it."""

    def __init__(self, rules: list[tuple[str, OIDCRule]], *, http: httpx.Client | None = None):
        self._rules = list(rules)
        self._issuers = {rule.issuer for _, rule in self._rules}
        self._http = http

    def client_id_for(self, token: str) -> str | None:
        if not self._rules or not looks_like_jwt(token):
            return None
        try:
            claims = self.verify(token)
        except (OIDCError, jwt.PyJWTError) as e:
            log.info("workload token refused: %s", e)
            return None
        except Exception:  # never let a bad token or a flaky issuer turn into a 500
            log.warning("workload token check failed", exc_info=True)
            return None
        matched = sorted({cid for cid, rule in self._rules if rule.matches(claims)})
        if len(matched) == 1:
            return matched[0]
        if matched:
            log.warning("workload token from %s matches several clients (%s); refused. Make their oidc "
                        "claims disjoint.", claims.get("iss"), ", ".join(matched))
        else:
            log.info("workload token from %s matches no client", claims.get("iss"))
        return None

    def verify(self, token: str) -> dict:
        """Check signature, `iss`, `exp`, `nbf` and `iat`; return the claims (`aud` is checked per rule)."""
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OIDCError(f"token algorithm {alg!r} not allowed")
        issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
        if not isinstance(issuer, str) or issuer not in self._issuers:
            raise OIDCError("token issuer is not configured for any client")
        http = self._http or http_client()
        md = discover(http, issuer, fail_ttl=FETCH_FAILURE_TTL)
        if md["issuer"] != issuer:
            raise OIDCError("discovery document names a different issuer")
        key = signing_key(http, md["jwks_uri"], header.get("kid"), alg, refetch_min_age=JWKS_REFETCH_MIN_AGE,
                          fail_ttl=FETCH_FAILURE_TTL)
        claims = jwt.decode(token, key, algorithms=[alg], issuer=issuer, leeway=LEEWAY_SECONDS,
                            options={"require": ["iss", "aud", "exp", "iat"], "verify_aud": False,
                                     "verify_iat": False})
        iat = claims["iat"]
        if isinstance(iat, bool) or not isinstance(iat, (int, float)) or iat > time.time() + LEEWAY_SECONDS:
            raise OIDCError("token issued in the future")
        return claims
