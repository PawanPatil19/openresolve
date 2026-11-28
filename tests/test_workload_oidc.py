"""Workload OIDC client auth (GitHub Actions style tokens), against a fake issuer."""
import textwrap
import threading
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from openresolve.auth import oidc
from openresolve.auth.workload import OIDCAuthenticator, looks_like_jwt, parse_rule
from openresolve.services.policy import hash_token, load_registry, set_registry
from tests.fakes_oidc import FakeIdP, mock_client, public_jwk, rsa_key

ISS = "https://token.idp.test"
GH = "https://token.actions.githubusercontent.com"

CLIENTS = f"""
clients:
  - id: ci-notifier
    token_sha256: {hash_token("static-ci-token")}
    purposes: [ci-failure-notification]
    allow: [{{from: github, to: slack}}]
    oidc:
      issuer: {ISS}
      audience: openresolve
      claims:
        repository_owner: acme
        repository: "acme/*"
        ref: refs/heads/main
  - id: release-bot
    purposes: [ci-failure-notification]
    allow: [{{from: github, to: slack}}]
    oidc:
      issuer: {ISS}
      audience: openresolve
      claims:
        repository_owner: acme
        repository: acme/release
"""


@pytest.fixture(autouse=True)
def _clear():
    oidc.clear_caches()
    yield
    oidc.clear_caches()
    set_registry(None)


@pytest.fixture
def idp():
    return FakeIdP(ISS, client_id="openresolve")


@pytest.fixture
def reg(tmp_path, idp):
    f = tmp_path / "clients.yaml"
    f.write_text(CLIENTS)
    return load_registry(f, http=mock_client(idp))


def gh_claims(idp, **over):
    base = {"repository_owner": "acme", "repository": "acme/api", "ref": "refs/heads/main",
            "sub": "repo:acme/api:ref:refs/heads/main", "repository_owner_id": "42"}
    base.update(over)
    return idp.claims(**base)


def who(reg, token):
    c = reg.authenticate(token)
    return c.id if c else None


def test_valid_token_maps_to_client(reg, idp):
    assert who(reg, idp.sign(gh_claims(idp))) == "ci-notifier"
    assert who(reg, idp.sign(gh_claims(idp, aud=["other", "openresolve"]))) == "ci-notifier"
    assert idp.hits["discovery"] == 1 and idp.hits["jwks"] == 1  # cached


def test_es256_token(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = {**jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True), "kid": "e1", "alg": "ES256"}
    idp = FakeIdP(ISS, client_id="openresolve")
    idp.jwks_keys = [jwk]
    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=mock_client(idp))
    assert who(r, idp.sign(gh_claims(idp), key=key, alg="ES256", kid="e1")) == "ci-notifier"


@pytest.mark.parametrize("over", [
    {"aud": "someone-else"},
    {"aud": None},
    {"iss": "https://evil.test"},
    {"exp": int(time.time()) - 3600},
    {"nbf": int(time.time()) + 3600},
    {"iat": int(time.time()) + 3600},
    {"iat": None},
    {"repository": "other/api", "repository_owner": "other"},
    {"ref": "refs/heads/feature"},
    {"ref": None},
    {"ref": ["refs/heads/main"]},
    {"repository": "acme/release"},  # matches both clients: ambiguous
])
def test_rejected_tokens(reg, idp, over):
    assert who(reg, idp.sign(gh_claims(idp, **over))) is None


def test_discovery_must_name_the_same_issuer(tmp_path):
    idp = FakeIdP(ISS, client_id="openresolve", discovery_issuer="https://other.test")
    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=mock_client(idp))
    assert who(r, idp.sign(gh_claims(idp, iss=ISS))) is None


def test_bad_signatures_and_algorithms(reg, idp):
    claims = gh_claims(idp)
    assert who(reg, idp.sign(claims, key=rsa_key(1))) is None  # right kid, wrong key
    assert who(reg, idp.sign(claims, kid="unknown")) is None
    assert who(reg, jwt.encode(claims, "s" * 32, algorithm="HS256", headers={"kid": "k1"})) is None
    assert who(reg, jwt.encode(claims, None, algorithm="none")) is None
    unsigned = jwt.encode(claims, None, algorithm="none") + "c2ln"
    assert who(reg, unsigned) is None
    assert who(reg, idp.sign(claims, alg="RS512")) is None
    assert who(reg, idp.sign(claims, alg="PS256")) is None


def test_unknown_kid_refetches_jwks_at_most_once_a_minute(reg, idp, monkeypatch):
    token = idp.sign(gh_claims(idp), key=rsa_key(1), kid="k2")
    assert who(reg, idp.sign(gh_claims(idp))) == "ci-notifier"
    assert idp.hits["jwks"] == 1
    for _ in range(5):
        assert who(reg, token) is None
    assert idp.hits["jwks"] == 1  # the copy is fresh: forged kids do not cause refetches
    idp.jwks_keys.append(public_jwk(rsa_key(1), "k2"))  # the issuer rotates in a new key
    real = time.time
    monkeypatch.setattr(oidc.time, "time", lambda: real() + 120)
    assert who(reg, token) == "ci-notifier"
    assert idp.hits["jwks"] == 2


def test_issuer_down_is_unauthenticated_not_an_error(tmp_path, idp):
    def boom(request):
        raise httpx.ConnectError("down")

    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=httpx.Client(transport=httpx.MockTransport(boom)))
    assert who(r, idp.sign(gh_claims(idp))) is None
    assert who(r, "static-ci-token") == "ci-notifier"


def test_unexpected_error_is_unauthenticated(reg, idp, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr("openresolve.auth.workload.discover", broken)
    assert who(reg, idp.sign(gh_claims(idp))) is None


def test_static_tokens_still_work(reg):
    assert who(reg, "static-ci-token") == "ci-notifier"
    assert who(reg, "nope") is None
    assert who(load_registry(), "dev-ci-notifier-token") == "ci-notifier"


def test_unconfigured_issuer_makes_no_request(idp):
    a = OIDCAuthenticator([], http=mock_client(idp))
    assert a.client_id_for(idp.sign(gh_claims(idp))) is None
    assert idp.hits["discovery"] == 0


def test_looks_like_jwt():
    assert looks_like_jwt("eyJh.eyJi.c2ln")
    for t in ["ors_abc", "a.b", "a.b.", "a.b.c.d", "a b.c.d", ""]:
        assert not looks_like_jwt(t)


def test_api_accepts_workload_token(client, reg, idp, db):
    from openresolve.seed import seed
    seed(db)
    set_registry(reg)
    body = {"from": "github:1001", "to": "slack", "purpose": "ci-failure-notification"}
    r = client.post("/v1/resolve", json=body, headers={"Authorization": "Bearer " + idp.sign(gh_claims(idp))})
    assert r.status_code == 200, r.text
    assert r.json()["ref"] == "slack:T0ACME:U0ALICE"
    bad = idp.sign(gh_claims(idp, aud="nope"))
    r = client.post("/v1/resolve", json=body, headers={"Authorization": "Bearer " + bad})
    assert r.status_code == 401 and r.json() == {"detail": "unauthorized"}


def rule(**over):
    raw = {"issuer": ISS, "audience": "openresolve", "claims": {"repository": "acme/api"}}
    raw.update(over)
    return raw


@pytest.mark.parametrize("raw, msg", [
    ("yes", "mapping"),
    (rule(issuer="http://idp.test"), "https"),
    (rule(issuer="https://idp.test?x=1"), "https"),
    (rule(issuer=None), "https"),
    (rule(audience=""), "audience"),
    (rule(audience=None), "audience"),
    (rule(claims={}), "at least one claim"),
    (rule(claims=None), "at least one claim"),
    (rule(claims={"repository_id": 123}), "string"),
    (rule(claims={"repository": ""}), "string"),
    (rule(claims={"aud": "x"}), "checked already"),
    (rule(extra=1), "unknown keys"),
    (rule(issuer=GH, claims={"repository": "acme/api"}), "repository_owner_id"),
    (rule(issuer=GH, claims={"repository_owner": "acme"}), "repository_owner_id"),  # logins can be renamed
    (rule(issuer=GH, claims={"repository_owner_id": "42*"}), "repository_owner_id"),
    (rule(issuer=GH, claims={"repository_owner_id": "acme"}), "repository_owner_id"),
    (rule(issuer=GH + "/acme-enterprise", claims={"repository": "acme/api"}), "repository_owner_id"),
])
def test_rule_validation(raw, msg):
    with pytest.raises(ValueError, match=msg):
        parse_rule(raw, "c")


def test_rule_validation_accepts_github_with_owner():
    r = parse_rule(rule(issuer=GH, claims={"repository_owner_id": "42", "ref": "refs/heads/*"}), "c")
    assert r.claims == (("ref", "refs/heads/*"), ("repository_owner_id", "42"))
    r = parse_rule(rule(issuer=GH, claims={"repository_owner_id": "42", "repository_owner": "acme"}), "c")
    assert dict(r.claims)["repository_owner"] == "acme"  # allowed as an extra claim


def test_literal_glob_characters_need_brackets():
    r = parse_rule(rule(claims={"environment": "prod[*]", "workflow": "a[?]b[[]c"}), "c")
    claims = {"iss": ISS, "aud": "openresolve"}
    assert r.matches({**claims, "environment": "prod*", "workflow": "a?b[c"})
    assert not r.matches({**claims, "environment": "prod-eu", "workflow": "a?b[c"})
    assert not r.matches({**claims, "environment": "prod*", "workflow": "axb[c"})


def test_bad_oidc_block_fails_registry_load(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(textwrap.dedent(f"""
        clients:
          - id: a
            purposes: [p]
            oidc: {{issuer: {GH}, audience: openresolve, claims: {{repository: "acme/x"}}}}
    """))
    with pytest.raises(ValueError, match="client 'a': oidc"):
        load_registry(f)


def test_failing_issuer_is_not_refetched_on_every_request(tmp_path, idp, monkeypatch):
    calls = []

    def down(request):
        calls.append(str(request.url))
        raise httpx.ConnectError("down")

    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=httpx.Client(transport=httpx.MockTransport(down)))
    token = idp.sign(gh_claims(idp))
    for _ in range(5):
        assert who(r, token) is None
    assert len(calls) == 1  # failure remembered for FETCH_FAILURE_TTL
    real = time.time
    monkeypatch.setattr(oidc.time, "time", lambda: real() + 31)
    assert who(r, token) is None
    assert len(calls) == 2


def test_issuer_recovers_after_failure_ttl(tmp_path, idp, monkeypatch):
    state = {"up": False}
    fake = mock_client(idp)

    def flaky(request):
        if not state["up"]:
            raise httpx.ConnectError("down")
        return fake.send(request)

    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=httpx.Client(transport=httpx.MockTransport(flaky)))
    assert who(r, idp.sign(gh_claims(idp))) is None
    state["up"] = True
    assert who(r, idp.sign(gh_claims(idp))) is None  # still inside the failure window
    real = time.time
    monkeypatch.setattr(oidc.time, "time", lambda: real() + 31)
    assert who(r, idp.sign(gh_claims(idp))) == "ci-notifier"


def _slow_client(idp, hits):
    fake = mock_client(idp)

    def handler(request):
        hits.append(str(request.url).rsplit("/", 1)[-1])
        time.sleep(0.05)  # widen the race window
        return fake.send(request)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _concurrently(fn, n=12):
    barrier = threading.Barrier(n)
    results = []

    def run():
        barrier.wait()
        results.append(fn())

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_concurrent_unknown_kids_cause_one_forced_refetch(tmp_path, idp, monkeypatch):
    hits: list[str] = []
    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=_slow_client(idp, hits))
    assert who(r, idp.sign(gh_claims(idp))) == "ci-notifier"
    assert hits.count("jwks") == 1
    real = time.time
    monkeypatch.setattr(oidc.time, "time", lambda: real() + 120)  # cached keys now old enough to refetch
    forged = idp.sign(gh_claims(idp), key=rsa_key(1), kid="forged")
    assert _concurrently(lambda: who(r, forged)) == [None] * 12
    assert hits.count("jwks") == 2


def test_concurrent_first_requests_fetch_once(tmp_path, idp):
    hits: list[str] = []
    f = tmp_path / "c.yaml"
    f.write_text(CLIENTS)
    r = load_registry(f, http=_slow_client(idp, hits))
    token = idp.sign(gh_claims(idp))
    assert _concurrently(lambda: who(r, token)) == ["ci-notifier"] * 12
    assert hits.count("openid-configuration") == 1 and hits.count("jwks") == 1
