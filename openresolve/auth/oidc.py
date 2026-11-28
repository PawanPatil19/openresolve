"""Generic OpenID Connect relying party (authorization-code flow + PKCE).

Used both for person SSO in front of ``/me`` (Okta, Entra ID, Google, any OIDC IdP) and for the
Google / Microsoft A2 self-claim link flows.

* Discovery (``/.well-known/openid-configuration``) and JWKS are fetched with an injected
  ``httpx.Client`` and cached in-process (tests pass a client built on ``httpx.MockTransport``).
* ID tokens are verified against the JWKS: signature (RS256 / ES256 only; ``none`` and HS* are
  refused), ``iss``, ``aud`` (+ ``azp`` for multi-audience tokens), ``exp``, ``iat`` and ``nonce``.
* Multi-tenant Microsoft (``/common/v2.0``) publishes the issuer as
  ``https://login.microsoftonline.com/{tenantid}/v2.0``; we substitute the token's ``tid`` claim
  (which must look like a GUID) before comparing. That is opt-in per provider (``allowed_tenants``):
  the self-service link flow accepts any tenant, person SSO only the tenants it is configured for.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode

import httpx
import jwt

ALLOWED_ALGS = ("RS256", "ES256")
CACHE_TTL_SECONDS = 3600
LEEWAY_SECONDS = 60
GOOGLE_ISSUER = "https://accounts.google.com"
MICROSOFT_ISSUER = "https://login.microsoftonline.com/{tenant}/v2.0"
# Tenant id Entra uses for personal Microsoft accounts (Outlook.com, Hotmail, Xbox, personal M365).
MSA_CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class OIDCError(Exception):
    """Discovery, token exchange or ID-token validation failed. Message is safe to show."""


# --------------------------------------------------------------------------- http client
_client: httpx.Client | None = None
_client_lock = threading.Lock()


def http_client() -> httpx.Client:
    """Shared outbound client. A FastAPI dependency so tests can override it with a MockTransport client."""
    global _client
    with _client_lock:
        if _client is None:
            _client = httpx.Client(timeout=10.0, follow_redirects=False)
        return _client


# --------------------------------------------------------------------------- caches
_cache: dict[str, tuple[float, dict]] = {}  # url -> (fetched at, data)
_failures: dict[str, float] = {}  # url -> when the last fetch failed
_url_locks: dict[str, threading.Lock] = {}  # one fetch per url at a time
_cache_lock = threading.Lock()


def clear_caches() -> None:
    with _cache_lock:
        _cache.clear()
        _failures.clear()


def _cached(url: str, *, force: bool, min_age: float, fail_ttl: float) -> dict | None:
    """The cached copy if it may be used, None if a fetch is needed. Raises during a recent failure."""
    now = time.time()
    with _cache_lock:
        hit = _cache.get(url)
        if hit and now - hit[0] < CACHE_TTL_SECONDS and (not force or now - hit[0] < min_age):
            return hit[1]
        failed = _failures.get(url)
        if fail_ttl and failed is not None and now - failed < fail_ttl:
            raise OIDCError(f"could not fetch {url} (failed recently)")
    return None


def _get_json(http: httpx.Client, url: str, *, force: bool = False, min_age: float = 0,
              fail_ttl: float = 0) -> dict:
    """GET a JSON object, cached for ``CACHE_TTL_SECONDS``.

    * ``force`` refetches, but only when the cached copy is at least ``min_age`` seconds old, so callers
      can bound refetches that a request can trigger.
    * ``fail_ttl``: after a failed fetch, fail at once for this many seconds instead of trying again.
    * Fetches of one url are serialized, and each waiter checks the cache again first, so concurrent
      callers cause one fetch, not one each.
    """
    if (data := _cached(url, force=force, min_age=min_age, fail_ttl=fail_ttl)) is not None:
        return data
    with _cache_lock:
        lock = _url_locks.setdefault(url, threading.Lock())
    with lock:
        if (data := _cached(url, force=force, min_age=min_age, fail_ttl=fail_ttl)) is not None:
            return data
        try:
            r = http.get(url, headers={"Accept": "application/json"})
            r.raise_for_status()
            data = r.json()
            if not isinstance(data, dict):
                raise ValueError("not a JSON object")
        except (httpx.HTTPError, ValueError) as e:
            with _cache_lock:
                _failures[url] = time.time()
            raise OIDCError(f"could not fetch {url}") from e
        with _cache_lock:
            _cache[url] = (time.time(), data)
            _failures.pop(url, None)
        return data


def discovery_url(issuer: str) -> str:
    return issuer.rstrip("/") + "/.well-known/openid-configuration"


def discover(http: httpx.Client, issuer: str, required: tuple[str, ...] = ("issuer", "jwks_uri"), *,
             fail_ttl: float = 0) -> dict:
    """The issuer's discovery document, checked to have non-empty string values for ``required``."""
    md = _get_json(http, discovery_url(issuer), fail_ttl=fail_ttl)
    for k in required:
        if not isinstance(md.get(k), str) or not md[k]:
            raise OIDCError(f"discovery document is missing {k}")
    return md


def signing_key(http: httpx.Client, jwks_uri: str, kid: str | None, alg: str, *, refetch_min_age: float = 0,
                fail_ttl: float = 0):
    """The public key in ``jwks_uri`` that signed a token with header ``kid`` / ``alg``.

    An unknown ``kid`` refetches the JWKS once (keys may have rotated), at most every
    ``refetch_min_age`` seconds. A token without ``kid`` is accepted only when the set has one key.
    """
    for force in (False, True):
        jwks = _get_json(http, jwks_uri, force=force, min_age=refetch_min_age, fail_ttl=fail_ttl)
        try:
            keyset = jwt.PyJWKSet.from_dict(jwks)
        except jwt.PyJWKError as e:
            raise OIDCError("provider JWKS is invalid") from e
        candidates = [k for k in keyset.keys if (kid is None or k.key_id == kid)]
        if kid is None and len(candidates) != 1:
            candidates = []  # no kid and several keys: ambiguous, refuse rather than guess
        if candidates:
            key = candidates[0]
            if key.algorithm_name != alg:  # e.g. an "oct" (HMAC) key, or RSA key with an ES256 header
                raise OIDCError("signing key does not match the token algorithm")
            return key.key
    raise OIDCError("token signed with an unknown key")


# --------------------------------------------------------------------------- PKCE / randomness
def pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge)`` for PKCE S256 (RFC 7636)."""
    verifier = secrets.token_urlsafe(48)  # 64 chars, within the 43..128 range
    return verifier, pkce_challenge(verifier)


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()


def new_nonce() -> str:
    return secrets.token_urlsafe(24)


# --------------------------------------------------------------------------- provider
@dataclass
class OIDCProvider:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    http: httpx.Client
    scopes: str = "openid email profile"
    extra_auth_params: dict[str, str] = field(default_factory=dict)
    # Extra accepted spellings of the issuer (Google historically also uses "accounts.google.com").
    alt_issuers: tuple[str, ...] = ()
    # Multi-tenant Microsoft discovery (issuer template with "{tenantid}"): which token ``tid`` values are
    # accepted. ``None`` = any tenant (only for A2 *linking* of work / personal accounts); a tuple restricts
    # it. The default (empty) refuses template issuers, so person SSO never accepts an arbitrary tenant.
    allowed_tenants: tuple[str, ...] | None = ()

    # ---- discovery
    @property
    def discovery_url(self) -> str:
        return discovery_url(self.issuer)

    def metadata(self) -> dict:
        return discover(self.http, self.issuer, ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"))

    # ---- step 1: redirect
    def authorization_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        md = self.metadata()
        params = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
                  "scope": self.scopes, "state": state, "nonce": nonce,
                  "code_challenge": code_challenge, "code_challenge_method": "S256", **self.extra_auth_params}
        sep = "&" if "?" in md["authorization_endpoint"] else "?"
        return md["authorization_endpoint"] + sep + urlencode(params)

    # ---- step 2: code -> tokens
    def exchange_code(self, code: str, *, code_verifier: str) -> dict:
        md = self.metadata()
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.client_id, "client_secret": self.client_secret, "code_verifier": code_verifier}
        try:
            r = self.http.post(md["token_endpoint"], data=data, headers={"Accept": "application/json"})
            body = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise OIDCError("token endpoint unreachable or returned invalid JSON") from e
        if r.status_code != 200 or not isinstance(body, dict) or "error" in body:
            err = body.get("error") if isinstance(body, dict) else None
            raise OIDCError(f"token exchange failed ({err or r.status_code})")
        if not isinstance(body.get("id_token"), str):
            raise OIDCError("token response has no id_token")
        return body

    # ---- step 3: verify
    def _signing_key(self, kid: str | None, alg: str):
        return signing_key(self.http, self.metadata()["jwks_uri"], kid, alg)

    def verify_id_token(self, id_token: str, *, nonce: str, now: float | None = None) -> dict:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as e:
            raise OIDCError("malformed ID token") from e
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OIDCError(f"ID token algorithm {alg!r} not allowed")
        key = self._signing_key(header.get("kid"), alg)
        try:
            claims = jwt.decode(
                id_token, key, algorithms=[alg], audience=self.client_id, leeway=LEEWAY_SECONDS,
                options={"require": ["iss", "sub", "aud", "exp", "iat"], "verify_iss": False,
                         "verify_iat": False, "verify_exp": now is None, "verify_nbf": now is None})
        except jwt.ExpiredSignatureError as e:
            raise OIDCError("ID token expired") from e
        except jwt.InvalidAudienceError as e:
            raise OIDCError("ID token audience mismatch") from e
        except jwt.PyJWTError as e:
            raise OIDCError(f"ID token invalid ({type(e).__name__})") from e
        t = time.time() if now is None else now
        if now is not None and int(claims["exp"]) < t - LEEWAY_SECONDS:
            raise OIDCError("ID token expired")
        if not isinstance(claims.get("iat"), (int, float)) or claims["iat"] > t + LEEWAY_SECONDS:
            raise OIDCError("ID token issued in the future")
        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.client_id:
            raise OIDCError("ID token authorized party mismatch")
        if claims["iss"] not in self.expected_issuers(claims):
            raise OIDCError("ID token issuer mismatch")
        got = claims.get("nonce")
        if not isinstance(got, str) or not nonce or not hmac.compare_digest(got, nonce):
            raise OIDCError("ID token nonce mismatch")
        return claims

    def expected_issuers(self, claims: dict) -> set[str]:
        issuer = self.metadata()["issuer"]
        if "{tenantid}" in issuer:  # Microsoft multi-tenant (common / organizations / consumers)
            tid = claims.get("tid")
            if not isinstance(tid, str) or not _GUID.match(tid):
                return set()
            if self.allowed_tenants is not None and tid.lower() not in {t.lower() for t in self.allowed_tenants}:
                return set()
            issuer = issuer.replace("{tenantid}", tid)
        return {issuer, *self.alt_issuers}

    def login(self, code: str, *, code_verifier: str, nonce: str) -> dict:
        """Exchange ``code`` and return the verified ID-token claims."""
        tokens = self.exchange_code(code, code_verifier=code_verifier)
        return self.verify_id_token(tokens["id_token"], nonce=nonce)


# --------------------------------------------------------------------------- presets
def preset(name: str, *, client_id: str, client_secret: str, redirect_uri: str, http: httpx.Client,
           issuer: str = "", tenant: str = "common", scopes: str | None = None,
           allowed_tenants: tuple[str, ...] | None = ()) -> OIDCProvider:
    """Build a provider for ``google``, ``microsoft`` (``tenant`` = GUID or ``common``) or ``generic`` (``issuer``)."""
    if name == "google":
        return OIDCProvider(GOOGLE_ISSUER, client_id, client_secret, redirect_uri, http,
                            scopes=scopes or "openid email profile",
                            extra_auth_params={"prompt": "select_account"}, alt_issuers=("accounts.google.com",))
    if name == "microsoft":
        return OIDCProvider(MICROSOFT_ISSUER.format(tenant=tenant or "common"), client_id, client_secret,
                            redirect_uri, http, scopes=scopes or "openid profile email",
                            extra_auth_params={"prompt": "select_account"}, allowed_tenants=allowed_tenants)
    if name == "generic":
        if not issuer:
            raise OIDCError("generic OIDC provider needs an issuer")
        return OIDCProvider(issuer.rstrip("/"), client_id, client_secret, redirect_uri, http,
                            scopes=scopes or "openid email profile", allowed_tenants=allowed_tenants)
    raise OIDCError(f"unknown OIDC preset {name!r}")
