"""Person SSO in front of /me, the self-view, and A2 self-claim linking for GitHub, Google and Microsoft."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from openresolve.auth import oidc
from openresolve.auth.session import used_flows
from openresolve.config import settings
from openresolve.models import Conflict, Identity, LinkEvent, LinkMethod
from openresolve.services import audit, lifecycle, linking
from tests.fakes_oidc import FakeGitHub, FakeIdP, mock_client

GH_API = "https://api.github.test"
MS_BASE = "https://login.microsoftonline.com/common/v2.0"
MS_DISC_ISS = "https://login.microsoftonline.com/{tenantid}/v2.0"
TID = "72f988bf-86f1-41af-91ab-2d7cd011db47"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    oidc.clear_caches()
    used_flows._seen.clear()
    for name, value in {"oidc_issuer": "", "oidc_client_id": "", "dev_mode": True, "github_oauth_client_id": "",
                        "google_oauth_client_id": "", "microsoft_client_id": "", "github_api_url": GH_API}.items():
        monkeypatch.setattr(settings, name, value)
    yield
    oidc.clear_caches()


@pytest.fixture
def fakes():
    return {
        "idp": FakeIdP("https://idp.test", client_id="dir-client"),
        "github": FakeGitHub(GH_API, client_id="gh-client"),
        "google": FakeIdP(oidc.GOOGLE_ISSUER, client_id="g-client"),
        "microsoft": FakeIdP(MS_BASE, client_id="ms-client", discovery_issuer=MS_DISC_ISS),
    }


@pytest.fixture
def app_http(client, fakes):
    http = mock_client(*fakes.values())
    client.app.dependency_overrides[oidc.http_client] = lambda: http
    yield http
    client.app.dependency_overrides.clear()


def mk(db, subject, given, family="X", email=None):
    p = lifecycle.upsert_person_from_scim(db, {"externalId": subject,
                                               "name": {"givenName": given, "familyName": family},
                                               "emails": [{"value": email or f"{subject}@acme.example"}]})
    db.commit()
    return p


def dev_login(client, person):
    r = client.get("/me/login")
    assert r.status_code == 200 and "DEV LOGIN" in r.text
    token = re.search(r'name="token" value="([^"]+)"', r.text).group(1)
    r = client.post("/me/dev-login", data={"person_id": person.person_id, "token": token}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/me"


def csrf_of(client) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', client.get("/me").text).group(1)


def live(monkeypatch, *providers):
    cfg = {"github": ("github_oauth_client_id", "gh-client"), "google": ("google_oauth_client_id", "g-client"),
           "microsoft": ("microsoft_client_id", "ms-client")}
    for p in providers:
        monkeypatch.setattr(settings, cfg[p][0], cfg[p][1])


def links(db, person):
    db.expire_all()
    return db.query(Identity).filter_by(person_id=person.person_id, revoked_at=None).all()


# --------------------------------------------------------------------------- login gate
def test_login_required(client, db):
    r = client.get("/me", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/me/login?next=/me")
    for prov in ("github", "google", "microsoft"):
        r = client.get(f"/me/link/{prov}/start", follow_redirects=False)
        assert r.status_code == 303 and "/me/login" in r.headers["location"]
        assert client.get(f"/me/link/{prov}/callback?state=x&dev_id=1", follow_redirects=False).status_code == 303
    assert client.post("/me/identities/x/remove", data={"csrf": "x"}).status_code == 401
    # The old unauthenticated ?person_id= flow is gone.
    a = mk(db, "a", "Alice")
    assert client.get(f"/selfservice/link/github/start?person_id={a.person_id}").status_code == 404


def test_forged_or_admin_cookie_is_not_a_person_session(client, db):
    a = mk(db, "a", "Alice")
    from openresolve.ui.routes import sign as admin_sign
    client.cookies.set("openresolve_person", admin_sign("session", {"pid": a.person_id, "nonce": "n"}, 3600))
    assert client.get("/me", follow_redirects=False).status_code == 303


def test_dev_login_only_in_dev_mode(client, db, monkeypatch):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    page = client.get("/me")
    assert page.status_code == 200 and "Alice" in page.text and "My identities" in page.text
    token = re.search(r'name="token" value="([^"]+)"', TestClient(client.app).get("/me/login").text).group(1)
    # Dev mode off and no issuer: SSO not configured, dev login gone.
    monkeypatch.setattr(settings, "dev_mode", False)
    other = TestClient(client.app)
    r = other.get("/me/login")
    assert r.status_code == 503 and "SSO not configured" in r.text
    assert other.post("/me/dev-login", data={"person_id": a.person_id, "token": token}).status_code == 404
    # A real issuer configured: dev login gone even with dev_mode on.
    monkeypatch.setattr(settings, "dev_mode", True)
    monkeypatch.setattr(settings, "oidc_issuer", "https://idp.test")
    assert other.post("/me/dev-login", data={"person_id": a.person_id, "token": token}).status_code == 404


def test_dev_login_rejects_inactive_and_bad_token(client, db):
    a = mk(db, "a", "Alice")
    mk(db, "z", "Zed")
    lifecycle.suspend_person(db, a.person_id, actor="admin:t", reason="leave")
    db.commit()
    assert "Alice" not in client.get("/me/login").text
    token = re.search(r'name="token" value="([^"]+)"', client.get("/me/login").text).group(1)
    r = client.post("/me/dev-login", data={"person_id": a.person_id, "token": token})
    assert r.status_code == 403 and "Account not active" in r.text
    assert client.post("/me/dev-login", data={"person_id": a.person_id, "token": "x.y"}).status_code == 400


# --------------------------------------------------------------------------- OIDC login
@pytest.fixture
def sso(monkeypatch):
    monkeypatch.setattr(settings, "oidc_issuer", "https://idp.test")
    monkeypatch.setattr(settings, "oidc_client_id", "dir-client")
    monkeypatch.setattr(settings, "oidc_client_secret", "dir-secret")


def oidc_login(client, idp, subject, *, nxt="/me", **claims):
    r = client.get(f"/me/login?next={nxt}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.test/authorize?")
    q = idp.approve(r.headers["location"], code="c-" + subject, sub=subject, **claims)
    assert q["redirect_uri"] == f"{settings.base_url}/me/callback"
    return client.get("/me/callback", params={"code": "c-" + subject, "state": q["state"]}, follow_redirects=False), q


def test_oidc_callback_maps_subject_to_session(client, db, sso, app_http, fakes):
    a = mk(db, "okta-a", "Alice")
    r, q = oidc_login(client, fakes["idp"], "okta-a", nxt="/me")
    assert r.status_code == 303 and r.headers["location"] == "/me"
    cookie = r.headers["set-cookie"]
    assert "openresolve_person=" in cookie and "HttpOnly" in cookie
    assert "samesite=lax" in cookie.lower() and "Path=/me" in cookie
    page = client.get("/me")
    assert page.status_code == 200 and a.display_name in page.text
    # Replaying the callback is refused.
    again = client.get("/me/callback", params={"code": "c-okta-a", "state": q["state"]}, follow_redirects=False)
    assert again.status_code == 400
    # Dev login is not available when a real IdP is configured.
    assert "DEV LOGIN" not in client.get("/me/login", follow_redirects=False).text


def test_oidc_callback_state_must_match_browser(client, db, sso, app_http, fakes):
    mk(db, "okta-a", "Alice")
    r = client.get("/me/login", follow_redirects=False)
    q = fakes["idp"].approve(r.headers["location"], code="c1", sub="okta-a")
    other = TestClient(client.app)  # no login-flow cookie
    assert other.get("/me/callback", params={"code": "c1", "state": q["state"]}).status_code == 400
    assert client.get("/me/callback", params={"code": "c1", "state": "forged"}).status_code == 400
    assert client.get("/me/callback", params={"error": "access_denied", "state": q["state"]}).status_code == 400


def test_oidc_bad_token_rejected(client, db, sso, app_http, fakes):
    mk(db, "okta-a", "Alice")
    r, _ = oidc_login(client, fakes["idp"], "okta-a", aud="someone-else")
    assert r.status_code == 400 and "openresolve_person=" not in r.headers.get("set-cookie", "")


def test_inactive_person_cannot_log_in(client, db, sso, app_http, fakes):
    a = mk(db, "okta-a", "Alice")
    lifecycle.suspend_person(db, a.person_id, actor="admin:t", reason="leave")
    db.commit()
    r, _ = oidc_login(client, fakes["idp"], "okta-a")
    assert r.status_code == 403 and "Account not active" in r.text
    unknown, _ = oidc_login(client, fakes["idp"], "nobody")
    assert unknown.status_code == 403 and "Account not active" in unknown.text  # same generic page
    assert client.get("/me", follow_redirects=False).status_code == 303


def test_session_dies_when_person_deactivated(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    lifecycle.suspend_person(db, a.person_id, actor="admin:t", reason="leave")
    db.commit()
    assert client.get("/me").status_code == 403


def test_email_subject_claim_requires_verified_email(client, db, sso, app_http, fakes, monkeypatch):
    monkeypatch.setattr(settings, "oidc_subject_claim", "email")
    mk(db, "alice@acme.example", "Alice")
    r, _ = oidc_login(client, fakes["idp"], "x", email="alice@acme.example", email_verified=False)
    assert r.status_code == 403
    r, _ = oidc_login(client, fakes["idp"], "y", email="alice@acme.example", email_verified=True)
    assert r.status_code == 303


def test_login_not_configured_without_dev_mode(client, monkeypatch):
    monkeypatch.setattr(settings, "dev_mode", False)
    assert client.get("/me/login").status_code == 503


def test_logout(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    assert client.post("/me/logout", data={"csrf": "bad"}).status_code == 403
    r = client.post("/me/logout", data={"csrf": csrf_of(client)})
    assert r.status_code == 200 and "Signed out" in r.text
    assert client.get("/me", follow_redirects=False).status_code == 303


# --------------------------------------------------------------------------- provider link flows
def start(client, provider):
    r = client.get(f"/me/link/{provider}/start", follow_redirects=False)
    return r


def test_github_link_end_to_end(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "github")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    r = start(client, "github")
    assert r.status_code == 303 and r.headers["location"].startswith("https://github.com/login/oauth/authorize?")
    q = fakes["github"].approve(r.headers["location"], id=5001, login="octo", email="alice@acme.example")
    assert q["redirect_uri"] == f"{settings.base_url}/me/link/github/callback"
    assert "openresolve_link=" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
    cb = client.get("/me/link/github/callback", params={"code": "gh-code", "state": q["state"]}, follow_redirects=False)
    assert cb.status_code == 303 and cb.headers["location"] == "/me"
    [ident] = links(db, a)
    assert (ident.provider, ident.tenant, ident.external_id, ident.handle) == (
        "github", settings.github_tenant, "5001", "octo")
    assert ident.assurance.value == "A2" and ident.link_method == LinkMethod.self_claim_oauth
    ev = db.query(LinkEvent).filter_by(identity_id=ident.identity_id, action="linked").one()
    assert ev.actor == f"user:{a.person_id}"
    page = client.get("/me").text
    assert "Linked your GitHub account octo (A2)" in page and "octo" in page and "A2 · Self-claimed" in page


def test_github_bad_code_does_not_link(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "github")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    q = fakes["github"].approve(start(client, "github").headers["location"], id=5001, login="octo")
    r = client.get("/me/link/github/callback", params={"code": "wrong", "state": q["state"]})
    assert r.status_code == 400 and "token exchange failed" in r.text
    assert links(db, a) == []


@pytest.mark.parametrize("hd,tenant", [("acme.com", "acme.com"), (None, "consumer")])
def test_google_link_workspace_and_gmail(client, db, monkeypatch, app_http, fakes, hd, tenant):
    live(monkeypatch, "google")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    r = start(client, "google")
    assert r.headers["location"].startswith("https://accounts.google.com/authorize?")
    email = "alice@acme.com" if hd else "alice.personal@gmail.com"
    q = fakes["google"].approve(r.headers["location"], code="g1", sub="10769150350006150715113082367",
                                email=email, email_verified=True, hd=hd)
    assert q["scope"] == "openid email profile" and q["redirect_uri"].endswith("/me/link/google/callback")
    cb = client.get("/me/link/google/callback", params={"code": "g1", "state": q["state"]}, follow_redirects=False)
    assert cb.status_code == 303
    [ident] = links(db, a)
    assert (ident.provider, ident.tenant, ident.external_id, ident.handle) == \
        ("google", tenant, "10769150350006150715113082367", email)
    assert ident.assurance.value == "A2"


def test_google_unverified_email_refused(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "google")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    q = fakes["google"].approve(start(client, "google").headers["location"], code="g1", sub="1", email="x@gmail.com",
                                email_verified=False)
    r = client.get("/me/link/google/callback", params={"code": "g1", "state": q["state"]})
    assert r.status_code == 400 and "unverified" in r.text
    assert links(db, a) == []


def test_google_bad_nonce_refused(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "google")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    q = fakes["google"].approve(start(client, "google").headers["location"], code="g1", sub="1", email_verified=True)
    claims, ch = fakes["google"].codes["g1"]
    fakes["google"].codes["g1"] = ({**claims, "nonce": "attacker"}, ch)
    r = client.get("/me/link/google/callback", params={"code": "g1", "state": q["state"]})
    assert r.status_code == 400 and links(db, a) == []


@pytest.mark.parametrize("tid,upn", [(TID, "alice@acme.onmicrosoft.com"),
                                     (oidc.MSA_CONSUMER_TENANT, "alice@outlook.com")])
def test_microsoft_link_work_and_personal(client, db, monkeypatch, app_http, fakes, tid, upn):
    live(monkeypatch, "microsoft")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    r = start(client, "microsoft")
    assert r.headers["location"].startswith(MS_BASE + "/authorize?")
    q = fakes["microsoft"].approve(r.headers["location"], code="m1", sub="pairwise-sub",
                                   oid="00000000-0000-0000-aaaa-000000000001", tid=tid,
                                   preferred_username=upn, email=upn,
                                   iss=f"https://login.microsoftonline.com/{tid}/v2.0")
    cb = client.get("/me/link/microsoft/callback", params={"code": "m1", "state": q["state"]}, follow_redirects=False)
    assert cb.status_code == 303
    [ident] = links(db, a)
    assert (ident.provider, ident.tenant, ident.external_id, ident.handle) == \
        ("microsoft", tid, "00000000-0000-0000-aaaa-000000000001", upn)


def test_microsoft_issuer_tenant_mismatch_refused(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "microsoft")
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    q = fakes["microsoft"].approve(start(client, "microsoft").headers["location"], code="m1", oid="o", tid=TID,
                                   iss=f"https://login.microsoftonline.com/{oidc.MSA_CONSUMER_TENANT}/v2.0")
    assert client.get("/me/link/microsoft/callback", params={"code": "m1", "state": q["state"]}).status_code == 400
    assert links(db, a) == []


def test_email_is_never_the_key(client, db, monkeypatch, app_http, fakes):
    """Bob's IdP email equals the Google email Alice links: the link still goes to Alice, keyed on sub."""
    live(monkeypatch, "google")
    a = mk(db, "a", "Alice")
    b = mk(db, "b", "Bob", email="shared@gmail.com")
    dev_login(client, a)
    for code, sub in (("g1", "111"), ("g2", "222")):  # two Google accounts reporting the same email
        q = fakes["google"].approve(start(client, "google").headers["location"], code=code, sub=sub,
                                    email="shared@gmail.com", email_verified=True)
        assert client.get("/me/link/google/callback", params={"code": code, "state": q["state"]},
                          follow_redirects=False).status_code == 303
    got = links(db, a)
    assert sorted(i.external_id for i in got) == ["111", "222"]
    assert all(i.external_id != "shared@gmail.com" for i in got)
    assert links(db, b) == []


def test_conflict_shows_admin_review(client, db, monkeypatch, app_http, fakes):
    live(monkeypatch, "github")
    a, b = mk(db, "a", "Alice"), mk(db, "b", "Bob")
    linking.link_identity(db, person_id=b.person_id, provider="github", tenant=settings.github_tenant,
                          external_id="5001", handle="octo", method=LinkMethod.provider_asserted, actor="system:sync")
    db.commit()
    dev_login(client, a)
    q = fakes["github"].approve(start(client, "github").headers["location"], id=5001, login="octo")
    client.get("/me/link/github/callback", params={"code": "gh-code", "state": q["state"]}, follow_redirects=False)
    assert "linked to someone else; an admin will review" in client.get("/me").text
    db.expire_all()
    assert db.query(Conflict).filter_by(claimant_person_id=a.person_id, status="open").count() == 1
    assert links(db, a) == []


# --------------------------------------------------------------------------- state hardening (dev stub path)
def stub_state(client, provider="github"):
    r = start(client, provider)
    assert r.status_code == 200 and "DEV STUB" in r.text
    return re.search(r'name="state" value="([^"]+)"', r.text).group(1)


def test_dev_stub_links_each_provider(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    for prov, params, expect in (
        ("github", {"dev_id": "5001", "dev_handle": "octo"}, (settings.github_tenant, "5001", "octo")),
        ("google", {"dev_id": "g-sub", "dev_handle": "a@gmail.com", "dev_tenant": "consumer"},
         ("consumer", "g-sub", "a@gmail.com")),
        ("microsoft", {"dev_id": "oid-1", "dev_handle": "a@outlook.com", "dev_tenant": oidc.MSA_CONSUMER_TENANT},
         (oidc.MSA_CONSUMER_TENANT, "oid-1", "a@outlook.com")),
    ):
        state = stub_state(client, prov)
        r = client.get(f"/me/link/{prov}/callback", params={"state": state, **params}, follow_redirects=False)
        assert r.status_code == 303, r.text
        ident = next(i for i in links(db, a) if i.provider == prov)
        assert (ident.tenant, ident.external_id, ident.handle) == expect and ident.assurance.value == "A2"


def test_state_replay_rejected(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    state = stub_state(client)
    cookie = client.cookies.get("openresolve_link")
    assert client.get("/me/link/github/callback", params={"state": state, "dev_id": "5"},
                      follow_redirects=False).status_code == 303
    client.cookies.set("openresolve_link", cookie)
    r = client.get("/me/link/github/callback", params={"state": state, "dev_id": "6"})
    assert r.status_code == 400 and "already used" in r.text
    assert [i.external_id for i in links(db, a)] == ["5"]


def test_state_cookie_missing_rejected(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    state = stub_state(client)
    client.cookies.delete("openresolve_link")
    r = client.get("/me/link/github/callback", params={"state": state, "dev_id": "5"})
    assert r.status_code == 400 and "not bound to this browser" in r.text
    # A validly signed state that was never issued to this browser's cookie is refused too.
    stub_state(client)
    from openresolve.api.selfservice import sign_state
    forged = sign_state(a.person_id, "github", "other-n")
    assert client.get("/me/link/github/callback", params={"state": forged, "dev_id": "5"}).status_code == 400
    assert links(db, a) == []


def test_state_cross_person_rejected(client, db):
    a, b = mk(db, "a", "Alice"), mk(db, "b", "Bob")
    dev_login(client, a)
    state = stub_state(client)
    cookie = client.cookies.get("openresolve_link")
    bob = TestClient(client.app)
    dev_login(bob, b)
    bob.cookies.set("openresolve_link", cookie)
    r = bob.get("/me/link/github/callback", params={"state": state, "dev_id": "5"})
    assert r.status_code == 400 and "different session" in r.text
    assert links(db, a) == [] and links(db, b) == []


def test_state_expired_or_wrong_provider_rejected(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    state = stub_state(client, "github")
    assert client.get("/me/link/google/callback", params={"state": state, "dev_id": "5"}).status_code == 400
    from openresolve.api.selfservice import sign_state
    old = sign_state(a.person_id, "github", "n", now=time.time() - 3600)
    assert client.get("/me/link/github/callback", params={"state": old, "dev_id": "5"}).status_code == 400
    assert client.get("/me/link/github/callback", params={"state": state + "x", "dev_id": "5"}).status_code == 400


def test_sso_login_refuses_foreign_tenant_on_common_issuer(client, db, monkeypatch, app_http, fakes):
    """Person SSO pointed at Entra /common must not let a user from any tenant in (unless allow-listed)."""
    monkeypatch.setattr(settings, "oidc_issuer", MS_BASE)
    monkeypatch.setattr(settings, "oidc_client_id", "ms-client")
    monkeypatch.setattr(settings, "oidc_subject_claim", "oid")
    mk(db, "00000000-0000-0000-aaaa-000000000001", "Alice")
    evil = "66666666-6666-6666-6666-666666666666"

    def attempt():
        c = TestClient(client.app)
        r = c.get("/me/login", follow_redirects=False)
        q = fakes["microsoft"].approve(r.headers["location"], code="m-login",
                                       oid="00000000-0000-0000-aaaa-000000000001", tid=evil, iss=f"https://login.microsoftonline.com/{evil}/v2.0")
        return c.get("/me/callback", params={"code": "m-login", "state": q["state"]}, follow_redirects=False)

    assert attempt().status_code == 400
    monkeypatch.setattr(settings, "oidc_allowed_tenants", [evil])
    assert attempt().status_code == 303


def test_dev_link_stub_unreachable_when_sso_configured(client, db, monkeypatch, app_http, fakes):
    """dev_mode left on behind a real IdP must not expose the type-any-account-id stub."""
    monkeypatch.setattr(settings, "oidc_issuer", "https://idp.test")
    monkeypatch.setattr(settings, "oidc_client_id", "dir-client")
    mk(db, "okta-a", "Alice")
    r, _ = oidc_login(client, fakes["idp"], "okta-a")
    assert r.status_code == 303
    for prov in ("github", "google", "microsoft"):
        assert start(client, prov).status_code == 503
        assert client.get(f"/me/link/{prov}/callback", params={"state": "x", "dev_id": "5001"}).status_code == 503


def test_link_not_configured_without_dev_mode(client, db, monkeypatch):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    monkeypatch.setattr(settings, "dev_mode", False)
    assert start(client, "github").status_code == 503
    assert start(client, "nope").status_code == 404


# --------------------------------------------------------------------------- self-view + remove
def test_self_view_shows_links_history_and_resolvers(client, db):
    a, b = mk(db, "a", "Alice"), mk(db, "b", "Bob")
    linking.link_identity(db, person_id=a.person_id, provider="slack", tenant="T0ACME", external_id="U0A",
                          handle="alice-slack", method=LinkMethod.provider_asserted, actor="system:sync")
    audit.record_access(db, client_id="ci-notifier", purpose="ci-failure-notification", subject_ref="github:acme:1",
                        result="hit", person_id=a.person_id)
    audit.record_access(db, client_id="secret-bot", purpose="other", subject_ref="github:acme:2", result="hit",
                        person_id=b.person_id)
    db.commit()
    dev_login(client, a)
    page = client.get("/me").text
    assert "alice-slack" in page and "A3 · Provider-asserted" in page
    assert "ci-notifier" in page and "secret-bot" not in page  # only my own access_log rows
    assert "linked" in page
    for label in ("Link GitHub", "Link Google account", "Link Microsoft account"):
        assert label in page
    assert "/remove" not in page  # A3 links cannot be removed by the person


def test_remove_requires_csrf_and_own_a2_link(client, db):
    a, b = mk(db, "a", "Alice"), mk(db, "b", "Bob")
    mine = linking.link_identity(db, person_id=a.person_id, provider="github", tenant="acme", external_id="5",
                                 handle="al", method=LinkMethod.self_claim_oauth, actor=f"user:{a.person_id}")
    a3 = linking.link_identity(db, person_id=a.person_id, provider="slack", tenant="T0ACME", external_id="U0A",
                               handle="al", method=LinkMethod.provider_asserted, actor="system:sync")
    theirs = linking.link_identity(db, person_id=b.person_id, provider="github", tenant="acme", external_id="6",
                                   handle="bo", method=LinkMethod.self_claim_oauth, actor=f"user:{b.person_id}")
    db.commit()
    dev_login(client, a)
    url = f"/me/identities/{mine.identity_id}/remove"
    assert url in client.get("/me").text
    assert client.post(url, data={}).status_code == 403
    assert client.post(url, data={"csrf": "wrong"}).status_code == 403
    token = csrf_of(client)
    assert client.post(f"/me/identities/{theirs.identity_id}/remove", data={"csrf": token}).status_code == 404
    assert client.post(f"/me/identities/{a3.identity_id}/remove", data={"csrf": token}).status_code == 404
    # Another person's CSRF token does not work for me.
    bob = TestClient(client.app)
    dev_login(bob, b)
    assert client.post(url, data={"csrf": csrf_of(bob)}).status_code == 403
    r = client.post(url, data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.get(Identity, mine.identity_id).revoked_at is not None
    assert db.get(Identity, theirs.identity_id).revoked_at is None
    ev = db.query(LinkEvent).filter_by(identity_id=mine.identity_id, action="revoked").one()
    assert ev.actor == f"user:{a.person_id}" and ev.reason == "removed by person"
    assert "Removed your github account al" in client.get("/me").text

