"""Admin console behind SSO: OIDC sign-in, admin group / allowlist, per-admin audit actor,
token login only in dev mode (or when enabled), and the failed-login rate limit."""
import re
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from openresolve.auth import oidc
from openresolve.auth.session import used_flows
from openresolve.config import settings
from openresolve.models import AuthFailure, LinkEvent
from openresolve.services import lifecycle
from tests.conftest import ADMIN
from tests.fakes_oidc import FakeIdP, mock_client

TOKEN = "dev-admin-token"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    oidc.clear_caches()
    used_flows._seen.clear()
    for name, value in {"oidc_issuer": "https://idp.test", "oidc_client_id": "dir-client",
                        "oidc_client_secret": "dir-secret", "admin_group": "openresolve-admins",
                        "admin_groups_claim": "groups", "admins": [], "admin_token_login": False,
                        "dev_mode": True}.items():
        monkeypatch.setattr(settings, name, value)
    yield
    oidc.clear_caches()


@pytest.fixture
def idp():
    return FakeIdP("https://idp.test", client_id="dir-client")


@pytest.fixture
def app_http(client, idp):
    http = mock_client(idp)
    client.app.dependency_overrides[oidc.http_client] = lambda: http
    yield http
    client.app.dependency_overrides.clear()


def start(client, nxt="/admin"):
    r = client.get(f"/admin/login?sso=1&next={nxt}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.test/authorize?")
    return r


def sso_login(client, idp, code="c1", nxt="/admin", **claims):
    r = start(client, nxt)
    q = idp.approve(r.headers["location"], code=code, **claims)
    assert q["redirect_uri"] == f"{settings.base_url}/admin/callback"
    return client.get("/admin/callback", params={"code": code, "state": q["state"]}, follow_redirects=False), q


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def mk(db, subject, given):
    p = lifecycle.upsert_person_from_scim(db, {"externalId": subject, "name": {"givenName": given,
                                                                                "familyName": "X"}})
    db.commit()
    return p


# --------------------------------------------------------------------------- sign-in
def test_group_member_signs_in_and_actions_record_who(client, db, app_http, idp):
    r, _ = sso_login(client, idp, sub="00u-ann", email="ann@acme.example", email_verified=True, name="Ann Admin",
                     groups=["staff", "openresolve-admins"])
    assert r.status_code == 200 and 'http-equiv="refresh"' in r.text
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("openresolve_admin="))
    assert "httponly" in session.lower() and "samesite=strict" in session.lower() and "Path=/admin" in session
    page = client.get("/admin")
    assert page.status_code == 200 and "Ann Admin" in page.text and "Signed in as" in page.text

    p = mk(db, "bob", "Bob")
    r = client.post(f"/admin/people/{p.person_id}/link", follow_redirects=False,
                    data={"provider": "slack", "external_id": "U0BOB", "justification": "TICKET-1",
                          "csrf": csrf_of(page.text)})
    assert r.status_code == 303
    db.expire_all()
    assert db.query(LinkEvent).filter_by(person_id=p.person_id, actor="admin:ann@acme.example").count() == 1


def test_flow_cookie_is_separate_from_person_login(client, app_http, idp):
    r = start(client)
    flow = next(c for c in r.headers.get_list("set-cookie") if c.startswith("openresolve_admin_login="))
    assert "Path=/admin/callback" in flow and "samesite=lax" in flow.lower() and "HttpOnly" in flow
    # The admin state is useless at the person callback (different cookie, different signing purpose).
    q = idp.approve(r.headers["location"], code="c1", groups=["openresolve-admins"])
    assert client.get("/me/callback", params={"code": "c1", "state": q["state"]}).status_code == 400


def test_not_an_admin_is_refused(client, app_http, idp):
    r, _ = sso_login(client, idp, sub="00u-eve", groups=["staff"])
    assert r.status_code == 403 and "Not an admin" in r.text
    assert not any(c.startswith("openresolve_admin=") for c in r.headers.get_list("set-cookie"))
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_allowlist_by_subject_and_verified_email(client, monkeypatch, app_http, idp):
    monkeypatch.setattr(settings, "admin_group", "")
    monkeypatch.setattr(settings, "admins", ["00u-sam", "Kim@Acme.example"])
    r, _ = sso_login(client, idp, code="a", sub="00u-sam")
    assert r.status_code == 200
    assert client.get("/admin").status_code == 200
    other = TestClient(client.app)
    r, _ = sso_login(other, idp, code="b", sub="00u-kim", email="kim@acme.example", email_verified=False)
    assert r.status_code == 403  # an unverified email never matches
    r, _ = sso_login(other, idp, code="c", sub="00u-kim", email="kim@acme.example", email_verified=True)
    assert r.status_code == 200


def test_groups_claim_is_configurable(client, monkeypatch, app_http, idp):
    monkeypatch.setattr(settings, "admin_groups_claim", "roles")
    r, _ = sso_login(client, idp, code="a", groups=["openresolve-admins"])
    assert r.status_code == 403
    r, _ = sso_login(client, idp, code="b", roles="openresolve-admins")
    assert r.status_code == 200


def test_no_admin_rule_configured_is_503(client, monkeypatch, app_http):
    monkeypatch.setattr(settings, "admin_group", "")
    monkeypatch.setattr(settings, "admins", [])
    r = client.get("/admin/login?sso=1")
    assert r.status_code == 503 and "OPENRESOLVE_ADMIN_GROUP" in r.text


def test_no_sso_and_no_dev_mode_is_503(client, monkeypatch):
    monkeypatch.setattr(settings, "dev_mode", False)
    monkeypatch.setattr(settings, "oidc_issuer", "")
    r = client.get("/admin/login")
    assert r.status_code == 503 and "OPENRESOLVE_OIDC_ISSUER" in r.text
    assert client.get("/admin/callback?state=x&code=y").status_code == 404


def test_callback_replay_and_foreign_browser_refused(client, app_http, idp):
    r0 = start(client)
    flow_cookie = client.cookies.get("openresolve_admin_login")
    q = idp.approve(r0.headers["location"], code="c1", groups=["openresolve-admins"])
    assert client.get("/admin/callback", params={"code": "c1", "state": q["state"]}).status_code == 200
    # Replay from another browser holding a copy of the flow cookie: the state is single-use.
    thief = TestClient(client.app)
    thief.cookies.set("openresolve_admin_login", flow_cookie, path="/admin/callback")
    idp.approve(r0.headers["location"], code="c1", groups=["openresolve-admins"])
    again = thief.get("/admin/callback", params={"code": "c1", "state": q["state"]})
    assert again.status_code == 400 and "already used" in again.text
    fresh = TestClient(client.app)
    r = start(fresh)
    q = idp.approve(r.headers["location"], code="c2", groups=["openresolve-admins"])
    other = TestClient(client.app)  # no flow cookie
    assert other.get("/admin/callback", params={"code": "c2", "state": q["state"]}).status_code == 400
    assert fresh.get("/admin/callback", params={"code": "c2", "state": "forged"}).status_code == 400
    assert fresh.get("/admin/callback", params={"error": "access_denied"}).status_code == 400


def test_bad_id_token_refused(client, app_http, idp):
    r, _ = sso_login(client, idp, aud="someone-else", groups=["openresolve-admins"])
    assert r.status_code == 400
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_logout_lands_on_signed_out_page(client, app_http, idp):
    sso_login(client, idp, groups=["openresolve-admins"])
    page = client.get("/admin")
    r = client.post("/admin/logout", data={"csrf": csrf_of(page.text)})
    assert r.status_code == 200 and "Signed out" in r.text
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_person_and_admin_sessions_do_not_mix(client, db, app_http, idp):
    sso_login(client, idp, groups=["openresolve-admins"])
    admin_cookie = client.cookies.get("openresolve_admin")
    person = TestClient(client.app)
    person.cookies.set("openresolve_person", admin_cookie)
    assert person.get("/me", follow_redirects=False).status_code == 303


# --------------------------------------------------------------------------- token login
def test_token_login_off_outside_dev_mode(client, monkeypatch, app_http):
    monkeypatch.setattr(settings, "dev_mode", False)
    assert client.post("/admin/login", data={"token": TOKEN}).status_code == 404
    r = client.get("/admin/login", follow_redirects=False)  # goes straight to the IdP
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.test/authorize?")
    monkeypatch.setattr(settings, "admin_token_login", True)
    page = client.get("/admin/login")
    assert page.status_code == 200 and "Sign in with SSO" in page.text and 'name="token"' in page.text
    assert client.post("/admin/login", data={"token": TOKEN}, follow_redirects=False).status_code == 303
    assert client.get("/admin").status_code == 200
    # Switching token login off again ends the token session.
    monkeypatch.setattr(settings, "admin_token_login", False)
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_rotation_revokes_token_sessions_not_sso_sessions(client, monkeypatch, app_http, idp):
    tok = TestClient(client.app)
    assert tok.post("/admin/login", data={"token": TOKEN}, follow_redirects=False).status_code == 303
    sso_login(client, idp, groups=["openresolve-admins"])
    monkeypatch.setattr(settings, "admin_token", "rotated")
    assert tok.get("/admin", follow_redirects=False).status_code == 303
    assert client.get("/admin", follow_redirects=False).status_code == 200


def test_api_bearer_actor_is_admin_token(client, db):
    p = mk(db, "bob", "Bob")
    r = client.post(f"/admin/api/people/{p.person_id}/links", headers=ADMIN,
                    json={"provider": "slack", "external_id": "U0BOB", "reason": "TICKET-2"})
    assert r.status_code == 200
    db.expire_all()
    assert db.query(LinkEvent).filter_by(person_id=p.person_id, actor="admin:token").count() == 1


def test_api_does_not_accept_the_console_cookie(client, app_http, idp):
    sso_login(client, idp, groups=["openresolve-admins"])
    assert client.get("/admin/api/people").status_code == 401


# --------------------------------------------------------------------------- rate limit
def test_failed_token_pastes_are_rate_limited(client, db):
    for _ in range(settings.admin_login_max_failures):
        assert client.post("/admin/login", data={"token": "wrong"}).status_code == 401
    r = client.post("/admin/login", data={"token": TOKEN}, follow_redirects=False)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # The API bearer path shares the same per-IP budget.
    r = client.get("/admin/api/people", headers=ADMIN)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_failed_api_bearer_attempts_are_rate_limited(client, db):
    bad = {"Authorization": "Bearer guess"}
    for _ in range(settings.admin_login_max_failures):
        assert client.get("/admin/api/people", headers=bad).status_code == 401
    assert client.get("/admin/api/people", headers=ADMIN).status_code == 429
    assert client.post("/admin/login", data={"token": TOKEN}).status_code == 429


def test_failures_outside_the_window_do_not_count(client, db):
    old = datetime.now(UTC) - timedelta(seconds=settings.admin_login_window_seconds + 5)
    db.add_all([AuthFailure(scope="admin", ip="testclient", occurred_at=old)
                for _ in range(settings.admin_login_max_failures)])
    db.add_all([AuthFailure(scope="admin", ip="10.9.9.9") for _ in range(settings.admin_login_max_failures)])
    db.commit()
    assert client.get("/admin/api/people", headers=ADMIN).status_code == 200
