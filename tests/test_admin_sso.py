"""Admin console behind SSO: OIDC sign-in, admin group / allowlist, per-admin audit actor,
token login only in dev mode (or when enabled), and the failed-login rate limit."""
import re
import threading
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from openresolve.auth import oidc
from openresolve.auth.session import used_flows
from openresolve.config import settings
from openresolve.models import AuthFailure, LinkEvent
from openresolve.services import lifecycle
from openresolve.services.shared_state import ip_key, record_login_failure
from openresolve.ui.routes import flow_cookie_name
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
    flow = next(c for c in r.headers.get_list("set-cookie") if c.startswith("openresolve_admin_login_"))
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
    q = idp.approve(r0.headers["location"], code="c1", groups=["openresolve-admins"])
    name = flow_cookie_name(q["state"])
    flow_cookie = client.cookies.get(name)
    assert flow_cookie
    assert client.get("/admin/callback", params={"code": "c1", "state": q["state"]}).status_code == 200
    # Replay from another browser holding a copy of the flow cookie: the state is single-use.
    thief = TestClient(client.app)
    thief.cookies.set(name, flow_cookie, path="/admin/callback")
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
    r = client.post("/admin/login", data={"token": "wrong"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # The API bearer path shares the same per-IP budget.
    r = client.get("/admin/api/people", headers={"Authorization": "Bearer guess"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_valid_token_is_never_locked_out(client, db):
    """Anyone on the same IP can burn the failure budget; the break-glass token must still work."""
    bad = {"Authorization": "Bearer guess"}
    for _ in range(settings.admin_login_max_failures + 3):
        client.get("/admin/api/people", headers=bad)
    assert client.get("/admin/api/people", headers=bad).status_code == 429
    assert client.get("/admin/api/people", headers=ADMIN).status_code == 200
    r = client.post("/admin/login", data={"token": TOKEN}, follow_redirects=False)
    assert r.status_code == 303


def test_failures_outside_the_window_do_not_count(client, db):
    old = datetime.now(UTC) - timedelta(seconds=settings.admin_login_window_seconds + 5)
    db.add_all([AuthFailure(scope="admin", ip=ip_key("testclient"), occurred_at=old)
                for _ in range(settings.admin_login_max_failures)])
    db.add_all([AuthFailure(scope="admin", ip=ip_key("10.9.9.9"))
                for _ in range(settings.admin_login_max_failures)])
    db.commit()
    assert client.get("/admin/api/people", headers={"Authorization": "Bearer guess"}).status_code == 401


def test_long_ip_is_stored_and_counted_the_same_way(db):
    long_ip = "203.0.113.7, " * 20
    for _ in range(settings.admin_login_max_failures):
        assert record_login_failure(db, long_ip) == 0
    assert record_login_failure(db, long_ip) > 0
    assert record_login_failure(db, "  " + long_ip.upper()) > 0  # same key after trimming / lower-casing
    assert all(len(r.ip) == 64 for r in db.query(AuthFailure))


def test_retry_after_uses_the_right_failure(db, monkeypatch):
    """Retry-After is when enough failures leave the window for the next one to be a 401 again."""
    window, budget = settings.admin_login_window_seconds, settings.admin_login_max_failures
    now = datetime.now(UTC)
    key = ip_key("198.51.100.1")
    # budget + 2 earlier failures: 2 old ones (290 s ago), the rest 10 s ago.
    db.add_all([AuthFailure(scope="admin", ip=key, occurred_at=now - timedelta(seconds=window - 10))
                for _ in range(2)])
    db.add_all([AuthFailure(scope="admin", ip=key, occurred_at=now - timedelta(seconds=10))
                for _ in range(budget)])
    db.commit()
    # With this attempt there are budget + 3 rows; 4 must leave, so the wait is set by a 10 s-old row.
    wait = record_login_failure(db, "198.51.100.1")
    assert window - 15 <= wait <= window - 5


def test_parallel_failures_cannot_exceed_the_budget(tmp_path, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    from openresolve.db import init_db, make_engine
    eng = make_engine(f"sqlite:///{tmp_path / 'f.db'}")
    init_db(eng)
    maker = sessionmaker(bind=eng)
    results: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(8)

    def worker():
        s = maker()
        barrier.wait()
        for _ in range(5):
            wait = record_login_failure(s, "192.0.2.50")
            with lock:
                results.append(wait)
        s.close()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    eng.dispose()
    # Never more than the budget gets a 401; under a race a few may see 429 early (the safe side).
    assert len(results) == 40 and 1 <= results.count(0) <= settings.admin_login_max_failures


# --------------------------------------------------------------------------- session re-checks
def test_changing_admin_rules_ends_sso_sessions(client, monkeypatch, app_http, idp):
    monkeypatch.setattr(settings, "admins", ["00u-sam"])
    sso_login(client, idp, sub="00u-sam")
    assert client.get("/admin", follow_redirects=False).status_code == 200
    monkeypatch.setattr(settings, "admins", [])  # Sam removed from the allowlist
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_disabling_sso_ends_sso_sessions(client, monkeypatch, app_http, idp):
    sso_login(client, idp, groups=["openresolve-admins"])
    assert client.get("/admin", follow_redirects=False).status_code == 200
    monkeypatch.setattr(settings, "admin_group", "")
    assert client.get("/admin", follow_redirects=False).status_code == 303
    monkeypatch.setattr(settings, "admin_group", "openresolve-admins")
    assert client.get("/admin", follow_redirects=False).status_code == 200
    monkeypatch.setattr(settings, "oidc_issuer", "")
    assert client.get("/admin", follow_redirects=False).status_code == 303


# --------------------------------------------------------------------------- multi-tenant issuer
MS_BASE = "https://login.microsoftonline.com/common/v2.0"
MS_DISC_ISS = "https://login.microsoftonline.com/{tenantid}/v2.0"
HOME_TID = "72f988bf-86f1-41af-91ab-2d7cd011db47"
PARTNER_TID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def entra(client, monkeypatch):
    ms = FakeIdP(MS_BASE, client_id="dir-client", discovery_issuer=MS_DISC_ISS)
    http = mock_client(ms)
    client.app.dependency_overrides[oidc.http_client] = lambda: http
    monkeypatch.setattr(settings, "oidc_issuer", MS_BASE)
    monkeypatch.setattr(settings, "oidc_allowed_tenants", [HOME_TID, PARTNER_TID])
    yield ms
    client.app.dependency_overrides.clear()


def entra_login(client, ms, code, tid, **claims):
    r = client.get("/admin/login?sso=1", follow_redirects=False)
    q = ms.approve(r.headers["location"], code=code, tid=tid,
                   iss=MS_DISC_ISS.replace("{tenantid}", tid), **claims)
    return client.get("/admin/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)


def test_multi_tenant_groups_need_an_admin_tenant(client, monkeypatch, entra):
    # A partner tenant can create a group with the same name: not enough on a multi-tenant issuer.
    r = entra_login(TestClient(client.app), entra, "a", PARTNER_TID, groups=["openresolve-admins"])
    assert r.status_code == 403
    r = entra_login(TestClient(client.app), entra, "b", HOME_TID, groups=["openresolve-admins"])
    assert r.status_code == 403  # no OPENRESOLVE_ADMIN_TENANTS yet
    monkeypatch.setattr(settings, "admin_tenants", [HOME_TID])
    r = entra_login(TestClient(client.app), entra, "c", HOME_TID, groups=["openresolve-admins"])
    assert r.status_code == 200
    r = entra_login(TestClient(client.app), entra, "d", PARTNER_TID, groups=["openresolve-admins"])
    assert r.status_code == 403


def test_multi_tenant_emails_need_an_admin_tenant_subjects_do_not(client, monkeypatch, entra):
    monkeypatch.setattr(settings, "admin_group", "")
    monkeypatch.setattr(settings, "admins", ["kim@acme.example", "sub-sam"])
    r = entra_login(TestClient(client.app), entra, "a", PARTNER_TID, sub="sub-x", email="kim@acme.example",
                    email_verified=True)
    assert r.status_code == 403
    r = entra_login(TestClient(client.app), entra, "b", PARTNER_TID, sub="sub-sam")
    assert r.status_code == 200
    monkeypatch.setattr(settings, "admin_tenants", [HOME_TID])
    r = entra_login(TestClient(client.app), entra, "c", HOME_TID, sub="sub-y", email="kim@acme.example",
                    email_verified=True)
    assert r.status_code == 200


def test_issuer_detection():
    from openresolve.ui import routes
    for iss, multi in (("https://login.microsoftonline.com/common/v2.0", True),
                       ("https://login.microsoftonline.com/organizations/v2.0", True),
                       ("https://idp.test", False)):
        settings_iss = settings.oidc_issuer
        settings.oidc_issuer = iss
        try:
            http = mock_client(FakeIdP(iss, client_id="dir-client"))
            assert routes.multi_tenant_issuer(http) is multi
        finally:
            settings.oidc_issuer = settings_iss
            oidc.clear_caches()


# --------------------------------------------------------------------------- small things
def test_two_tabs_signing_in_do_not_break_each_other(client, app_http, idp):
    r1, r2 = start(client), start(client)
    q1 = idp.approve(r1.headers["location"], code="t1", groups=["openresolve-admins"])
    idp.approve(r2.headers["location"], code="t2", groups=["openresolve-admins"])
    assert client.get("/admin/callback", params={"code": "t1", "state": q1["state"]}).status_code == 200


def test_email_verified_as_string(client, monkeypatch, app_http, idp):
    monkeypatch.setattr(settings, "admin_group", "")
    monkeypatch.setattr(settings, "admins", ["kim@acme.example"])
    r, _ = sso_login(TestClient(client.app), idp, code="a", email="kim@acme.example", email_verified="True")
    assert r.status_code == 200
    r, _ = sso_login(TestClient(client.app), idp, code="b", email="kim@acme.example", email_verified="false")
    assert r.status_code == 403
