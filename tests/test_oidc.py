import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from openresolve.auth import oidc
from tests.fakes_oidc import FakeIdP, mock_client, public_jwk, query, rsa_key

CID = "client-123"


@pytest.fixture(autouse=True)
def _clear():
    oidc.clear_caches()
    yield
    oidc.clear_caches()


def make(idp: FakeIdP, *, issuer: str | None = None) -> oidc.OIDCProvider:
    return oidc.preset("generic", issuer=issuer or idp.base, client_id=CID, client_secret="s",
                       redirect_uri="https://dir.test/me/callback", http=mock_client(idp))


@pytest.fixture
def idp():
    return FakeIdP("https://idp.test", client_id=CID)


def test_discovery_is_cached(idp):
    p = make(idp)
    assert p.metadata()["token_endpoint"] == "https://idp.test/token"
    p.metadata()
    p.authorization_url(state="s", nonce="n", code_challenge="c")
    assert idp.hits["discovery"] == 1


def test_discovery_missing_fields_rejected():
    import httpx
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"issuer": "x"})))
    p = oidc.preset("generic", issuer="https://bad.test", client_id=CID, client_secret="", redirect_uri="r", http=http)
    with pytest.raises(oidc.OIDCError, match="missing"):
        p.metadata()


def test_pkce_s256():
    verifier, challenge = oidc.pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert challenge == base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert oidc.pkce_pair()[0] != verifier


def test_authorization_url_and_code_exchange(idp):
    p = make(idp)
    verifier, challenge = oidc.pkce_pair()
    url = p.authorization_url(state="st", nonce="nn", code_challenge=challenge)
    q = query(url)
    assert url.startswith("https://idp.test/authorize?")
    assert q == {**q, "response_type": "code", "client_id": CID, "state": "st", "nonce": "nn",
                 "code_challenge": challenge, "code_challenge_method": "S256", "scope": "openid email profile",
                 "redirect_uri": "https://dir.test/me/callback"}
    idp.approve(url, code="c1", sub="alice")
    claims = p.login("c1", code_verifier=verifier, nonce="nn")
    assert claims["sub"] == "alice"
    assert idp.token_requests[0]["grant_type"] == "authorization_code"
    # Wrong verifier (PKCE) -> the IdP refuses the code.
    idp.approve(url, code="c2")
    with pytest.raises(oidc.OIDCError, match="token exchange failed"):
        p.login("c2", code_verifier="wrong-" + verifier, nonce="nn")


def test_verify_good_token(idp):
    p = make(idp)
    claims = p.verify_id_token(idp.sign(idp.claims(nonce="n1", email="a@x")), nonce="n1")
    assert claims["sub"] == "sub-1" and claims["email"] == "a@x"


def test_verify_bad_signature(idp):
    p = make(idp)
    forged = idp.sign(idp.claims(nonce="n"), key=rsa_key(1))  # same kid, attacker's key
    with pytest.raises(oidc.OIDCError, match="invalid"):
        p.verify_id_token(forged, nonce="n")


def test_verify_tampered_payload(idp):
    p = make(idp)
    h, b, s = idp.sign(idp.claims(nonce="n")).split(".")
    body = json.loads(base64.urlsafe_b64decode(b + "=="))
    body["sub"] = "someone-else"
    b2 = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    with pytest.raises(oidc.OIDCError):
        p.verify_id_token(f"{h}.{b2}.{s}", nonce="n")


def test_verify_bad_audience(idp):
    p = make(idp)
    with pytest.raises(oidc.OIDCError, match="audience"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", aud="other-client")), nonce="n")
    # Multi-audience token must name us as azp.
    with pytest.raises(oidc.OIDCError, match="authorized party"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", aud=[CID, "other"], azp="other")), nonce="n")
    assert p.verify_id_token(idp.sign(idp.claims(nonce="n", aud=[CID, "other"], azp=CID)), nonce="n")


def test_verify_expired_and_future_iat(idp):
    p = make(idp)
    now = int(time.time())
    with pytest.raises(oidc.OIDCError, match="expired"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", iat=now - 4000, exp=now - 3600)), nonce="n")
    with pytest.raises(oidc.OIDCError, match="future"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", iat=now + 3600, exp=now + 7200)), nonce="n")
    with pytest.raises(oidc.OIDCError, match="expired"):  # explicit clock
        p.verify_id_token(idp.sign(idp.claims(nonce="n")), nonce="n", now=now + 3600)


def test_verify_missing_exp_rejected(idp):
    p = make(idp)
    with pytest.raises(oidc.OIDCError):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", exp=None)), nonce="n")


def test_verify_bad_nonce_and_issuer(idp):
    p = make(idp)
    with pytest.raises(oidc.OIDCError, match="nonce"):
        p.verify_id_token(idp.sign(idp.claims(nonce="other")), nonce="n")
    with pytest.raises(oidc.OIDCError, match="nonce"):
        p.verify_id_token(idp.sign(idp.claims()), nonce="n")
    with pytest.raises(oidc.OIDCError, match="issuer"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n", iss="https://evil.test")), nonce="n")


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_alg_none_and_hmac_rejected(idp):
    p = make(idp)
    claims = idp.claims(nonce="n")
    unsigned = f"{_b64({'alg': 'none', 'typ': 'JWT', 'kid': 'k1'})}.{_b64(claims)}."
    with pytest.raises(oidc.OIDCError, match="not allowed"):
        p.verify_id_token(unsigned, nonce="n")
    # Classic key-confusion: HS256 "signed" with the RSA public key.
    pem = idp.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    hs = f"{_b64({'alg': 'HS256', 'typ': 'JWT', 'kid': 'k1'})}.{_b64(claims)}"
    sig = base64.urlsafe_b64encode(hmac.new(pem, hs.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    with pytest.raises(oidc.OIDCError, match="not allowed"):
        p.verify_id_token(f"{hs}.{sig}", nonce="n")


def test_unknown_kid_refetches_jwks_once(idp):
    p = make(idp)
    p.verify_id_token(idp.sign(idp.claims(nonce="n")), nonce="n")
    assert idp.hits["jwks"] == 1
    # Key rotation: the IdP publishes a new key; the cached JWKS lacks it -> one refetch.
    new = rsa_key(2)
    idp.jwks_keys = [public_jwk(new, "k2")]
    assert p.verify_id_token(idp.sign(idp.claims(nonce="n"), key=new, kid="k2"), nonce="n")
    assert idp.hits["jwks"] == 2
    with pytest.raises(oidc.OIDCError, match="unknown key"):
        p.verify_id_token(idp.sign(idp.claims(nonce="n"), kid="nope"), nonce="n")


MS_BASE = "https://login.microsoftonline.com/common/v2.0"
MS_DISC_ISS = "https://login.microsoftonline.com/{tenantid}/v2.0"
TID = "72f988bf-86f1-41af-91ab-2d7cd011db47"


def test_microsoft_common_issuer_substitutes_tid():
    ms = FakeIdP(MS_BASE, client_id=CID, discovery_issuer=MS_DISC_ISS)
    p = oidc.preset("microsoft", client_id=CID, client_secret="s", redirect_uri="r", http=mock_client(ms),
                    allowed_tenants=None)
    assert p.issuer == MS_BASE
    iss = f"https://login.microsoftonline.com/{TID}/v2.0"
    ok = p.verify_id_token(ms.sign(ms.claims(nonce="n", iss=iss, tid=TID, oid="o1")), nonce="n")
    assert ok["tid"] == TID
    personal = f"https://login.microsoftonline.com/{oidc.MSA_CONSUMER_TENANT}/v2.0"
    assert p.verify_id_token(ms.sign(ms.claims(nonce="n", iss=personal, tid=oidc.MSA_CONSUMER_TENANT)), nonce="n")
    # iss for one tenant, tid claim for another -> reject.
    other = "11111111-2222-3333-4444-555555555555"
    with pytest.raises(oidc.OIDCError, match="issuer"):
        p.verify_id_token(ms.sign(ms.claims(nonce="n", iss=iss, tid=other)), nonce="n")
    # The literal template, a missing tid, or a non-GUID tid never match.
    with pytest.raises(oidc.OIDCError, match="issuer"):
        p.verify_id_token(ms.sign(ms.claims(nonce="n", iss=MS_DISC_ISS)), nonce="n")
    with pytest.raises(oidc.OIDCError, match="issuer"):
        p.verify_id_token(ms.sign(ms.claims(nonce="n", iss="https://login.microsoftonline.com/x/v2.0", tid="x")),
                          nonce="n")


def test_multi_tenant_issuer_needs_explicit_tenant_opt_in():
    """A /common issuer must not accept every Entra tenant unless the caller opts in (person SSO does not)."""
    ms = FakeIdP(MS_BASE, client_id=CID, discovery_issuer=MS_DISC_ISS)
    iss = f"https://login.microsoftonline.com/{TID}/v2.0"
    tok = ms.sign(ms.claims(nonce="n", iss=iss, tid=TID))
    for p in (oidc.preset("generic", issuer=MS_BASE, client_id=CID, client_secret="s", redirect_uri="r",
                          http=mock_client(ms)),
              oidc.preset("microsoft", client_id=CID, client_secret="s", redirect_uri="r", http=mock_client(ms))):
        with pytest.raises(oidc.OIDCError, match="issuer"):
            p.verify_id_token(tok, nonce="n")
    only = oidc.preset("generic", issuer=MS_BASE, client_id=CID, client_secret="s", redirect_uri="r",
                       http=mock_client(ms), allowed_tenants=(TID.upper(),))
    assert only.verify_id_token(tok, nonce="n")["tid"] == TID
    other = "11111111-2222-3333-4444-555555555555"
    with pytest.raises(oidc.OIDCError, match="issuer"):
        only.verify_id_token(ms.sign(ms.claims(nonce="n", iss=f"https://login.microsoftonline.com/{other}/v2.0",
                                               tid=other)), nonce="n")


def test_google_preset_accepts_both_issuer_spellings():
    g = FakeIdP(oidc.GOOGLE_ISSUER, client_id=CID)
    p = oidc.preset("google", client_id=CID, client_secret="s", redirect_uri="r", http=mock_client(g))
    for iss in ("https://accounts.google.com", "accounts.google.com"):
        assert p.verify_id_token(g.sign(g.claims(nonce="n", iss=iss)), nonce="n")
    with pytest.raises(oidc.OIDCError):
        oidc.preset("nope", client_id="", client_secret="", redirect_uri="", http=mock_client())
    with pytest.raises(oidc.OIDCError):
        oidc.preset("generic", client_id="", client_secret="", redirect_uri="", http=mock_client())


def test_es256_supported():
    from cryptography.hazmat.primitives.asymmetric import ec
    idp = FakeIdP("https://ec.test", client_id=CID)
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    idp.jwks_keys = [{**jwk, "kid": "e1", "alg": "ES256", "use": "sig"}]
    p = make(idp)
    tok = jwt.encode(idp.claims(nonce="n"), key, algorithm="ES256", headers={"kid": "e1"})
    assert p.verify_id_token(tok, nonce="n")["sub"] == "sub-1"
    # RS256 header pointing at the EC key -> mismatch refused.
    with pytest.raises(oidc.OIDCError):
        p.verify_id_token(idp.sign(idp.claims(nonce="n"), kid="e1"), nonce="n")
