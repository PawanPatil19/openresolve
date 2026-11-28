"""Offline fakes for OIDC / OAuth providers: an httpx.MockTransport router and a fake IdP with a local RSA key."""
from __future__ import annotations

import time
from collections import Counter
from functools import lru_cache
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from openresolve.auth.oidc import pkce_challenge


@lru_cache(maxsize=4)
def rsa_key(n: int = 0):
    """Deterministic-per-run test keys (cached: generating RSA keys is slow)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_jwk(key, kid: str) -> dict:
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {**jwk, "kid": kid, "use": "sig", "alg": "RS256"}


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


class FakeIdP:
    """``base`` hosts discovery/authorize/token/jwks; ``discovery_issuer`` is what discovery advertises."""

    def __init__(self, base: str, *, client_id: str, discovery_issuer: str | None = None, kid: str = "k1"):
        self.base = base.rstrip("/")
        self.client_id = client_id
        self.discovery_issuer = discovery_issuer or self.base
        self.kid = kid
        self.key = rsa_key(0)
        self.jwks_keys = [public_jwk(self.key, kid)]
        self.codes: dict[str, tuple[dict, str]] = {}  # code -> (claims, pkce challenge)
        self.hits: Counter = Counter()
        self.token_requests: list[dict] = []

    # ---- tokens
    def claims(self, **over) -> dict:
        now = int(time.time())
        base = {"iss": self.discovery_issuer, "aud": self.client_id, "sub": "sub-1", "iat": now, "exp": now + 300}
        base.update(over)
        return {k: v for k, v in base.items() if v is not None}

    def sign(self, claims: dict, *, key=None, alg: str = "RS256", kid: str | None = "__default__") -> str:
        headers = {} if kid is None else {"kid": self.kid if kid == "__default__" else kid}
        return jwt.encode(claims, key or self.key, algorithm=alg, headers=headers)

    def approve(self, authorize_url: str, code: str = "code-1", **claims) -> dict:
        """Simulate the user approving: remember claims (with the request's nonce) for ``code``."""
        q = query(authorize_url)
        assert q["code_challenge_method"] == "S256" and q["client_id"] == self.client_id
        self.codes[code] = (self.claims(nonce=q["nonce"], **claims), q["code_challenge"])
        return q

    # ---- http
    def handle(self, request: httpx.Request) -> httpx.Response | None:
        url = str(request.url).split("?")[0]
        if url == self.base + "/.well-known/openid-configuration":
            self.hits["discovery"] += 1
            return httpx.Response(200, json={
                "issuer": self.discovery_issuer, "authorization_endpoint": self.base + "/authorize",
                "token_endpoint": self.base + "/token", "jwks_uri": self.base + "/jwks",
                "id_token_signing_alg_values_supported": ["RS256"]})
        if url == self.base + "/jwks":
            self.hits["jwks"] += 1
            return httpx.Response(200, json={"keys": self.jwks_keys})
        if url == self.base + "/token" and request.method == "POST":
            self.hits["token"] += 1
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_requests.append(form)
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None or pkce_challenge(form.get("code_verifier", "")) != entry[1]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer",
                                             "id_token": self.sign(entry[0])})
        return None


class FakeGitHub:
    def __init__(self, api_url: str, *, client_id: str):
        self.api_url = api_url.rstrip("/")
        self.client_id = client_id
        self.codes: dict[str, tuple[dict, str]] = {}  # code -> (user json, challenge)
        self.tokens: dict[str, dict] = {}

    def approve(self, authorize_url: str, code: str = "gh-code", **user) -> dict:
        q = query(authorize_url)
        assert q["scope"] == "read:user" and q["client_id"] == self.client_id
        self.codes[code] = (user, q["code_challenge"])
        return q

    def handle(self, request: httpx.Request) -> httpx.Response | None:
        url = str(request.url).split("?")[0]
        if url == "https://github.com/login/oauth/access_token" and request.method == "POST":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None or pkce_challenge(form.get("code_verifier", "")) != entry[1]:
                return httpx.Response(200, json={"error": "bad_verification_code"})
            token = f"gho_{len(self.tokens)}"
            self.tokens[token] = entry[0]
            return httpx.Response(200, json={"access_token": token, "token_type": "bearer", "scope": "read:user"})
        if url == self.api_url + "/user":
            user = self.tokens.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
            return httpx.Response(200, json=user) if user else httpx.Response(401, json={"message": "Bad credentials"})
        return None


def mock_client(*fakes) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        for f in fakes:
            resp = f.handle(request)
            if resp is not None:
                return resp
        return httpx.Response(404, json={"error": "no fake for " + str(request.url)})

    return httpx.Client(transport=httpx.MockTransport(handler))
