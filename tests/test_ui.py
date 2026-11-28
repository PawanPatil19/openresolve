"""Admin console (server-rendered HTML). Uses a local app with only the UI router mounted."""
import re
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openresolve.crypto import email_hmac, encrypt
from openresolve.models import (
    AccessLog,
    Assurance,
    Conflict,
    Identity,
    IdentityState,
    LinkEvent,
    LinkMethod,
    Person,
    PersonStatus,
    PiiVault,
    ProviderAccount,
    Suggestion,
)

TOKEN = "dev-admin-token"


@pytest.fixture
def ui():
    from openresolve.ui import routes
    app = FastAPI()
    app.include_router(routes.router)
    routes.mount_static(app)
    with TestClient(app, base_url="http://testserver") as c:
        yield c


@pytest.fixture
def authed(ui):
    r = ui.post("/admin/login", data={"token": TOKEN, "next": "/admin"}, follow_redirects=False)
    assert r.status_code == 303
    return ui


def csrf_of(html: str) -> str:
    tokens = re.findall(r'name="csrf" value="([^"]*)"', html)
    assert tokens, "no csrf field"
    assert all(t == tokens[0] and t for t in tokens), "every form must carry the same non-empty CSRF token"
    return tokens[0]


@pytest.fixture
def seed(db):
    alice = Person(idp_issuer="https://idp.example.com", idp_subject="00u-alice", display_name="Alice Chen")
    bob = Person(idp_issuer="https://idp.example.com", idp_subject="00u-bob", display_name="Bob Diaz")
    gone = Person(idp_issuer="https://idp.example.com", idp_subject="00u-gone", display_name="Gone Person",
                  status=PersonStatus.deprovisioned)
    db.add_all([alice, bob, gone])
    db.flush()
    db.add(PiiVault(person_id=alice.person_id, email_hmac=email_hmac("alice@acme.com"),
                    email_ciphertext=encrypt("alice@acme.com")))
    gh = Identity(person_id=alice.person_id, provider="github", tenant="acme", external_id="1001", handle="alicec",
                  link_method=LinkMethod.provider_asserted, assurance=Assurance.A3)
    sl = Identity(person_id=alice.person_id, provider="slack", tenant="T0ACME", external_id="U0ALICE",
                  handle="alice", link_method=LinkMethod.self_claim_oauth, assurance=Assurance.A2)
    bob_gh = Identity(person_id=bob.person_id, provider="github", tenant="acme", external_id="2002", handle="bobd",
                      link_method=LinkMethod.admin_manual, assurance=Assurance.A1, state=IdentityState.frozen)
    db.add_all([gh, sl, bob_gh])
    db.flush()
    db.add_all([
        ProviderAccount(provider="slack", tenant="T0ACME", external_id="U0STRAY", handle="stray.user"),
        ProviderAccount(provider="github", tenant="acme", external_id="1001", handle="alicec"),
        Suggestion(person_id=bob.person_id, provider="slack", tenant="T0ACME", external_id="U0STRAY", score=62,
                   reason="display name similar"),
        Conflict(provider="github", tenant="acme", external_id="2002", existing_identity_id=bob_gh.identity_id,
                 claimant_person_id=alice.person_id, claimant_method="self_claim_oauth", claimant_handle="bobd"),
        LinkEvent(person_id=alice.person_id, identity_id=gh.identity_id, action="linked", actor="system:sync",
                  reason="SAML external identity"),
        AccessLog(client_id="ci-notifier", purpose="ci_failure", subject_ref="github:acme:1001",
                  person_id=alice.person_id, result="hit", occurred_at=datetime.now(UTC)),
        AccessLog(client_id="cve-agent", purpose="cve_alert", subject_ref="github:acme:9999", result="denied"),
    ])
    db.commit()
    return {"alice": alice, "bob": bob, "gone": gone, "gh": gh, "sl": sl, "bob_gh": bob_gh}


# ---------------------------------------------------------------- auth
@pytest.mark.parametrize("path", ["/admin", "/admin/people", "/admin/queues/unmapped", "/admin/queues/conflicts",
                                  "/admin/audit"])
def test_login_required_redirects(ui, path):
    r = ui.get(path, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/admin/login?next=")


def test_root_redirects_to_admin(ui):
    r = ui.get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/admin"


def test_bad_token_rejected(ui):
    r = ui.post("/admin/login", data={"token": "nope"}, follow_redirects=False)
    assert r.status_code == 401
    assert "not valid" in r.text
    assert "openresolve_admin" not in r.headers.get("set-cookie", "")
    assert ui.get("/admin", follow_redirects=False).status_code == 303


def test_tampered_cookie_rejected(ui):
    ui.cookies.set("openresolve_admin", "eyJleHAiOjk5OTk5OTk5OTl9.forged", path="/admin")
    assert ui.get("/admin", follow_redirects=False).status_code == 303


def test_rotating_admin_token_invalidates_sessions(authed, monkeypatch):
    from openresolve.config import settings
    assert authed.get("/admin", follow_redirects=False).status_code == 200
    monkeypatch.setattr(settings, "admin_token", "rotated-token")
    assert authed.get("/admin", follow_redirects=False).status_code == 303


def test_login_works_and_sets_hardened_cookie(ui, seed):
    r = ui.post("/admin/login", data={"token": TOKEN, "next": "/admin/people"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/people"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    page = ui.get("/admin")
    assert page.status_code == 200
    assert "Active people" in page.text and "Run sync now" in page.text


def test_login_next_open_redirect_blocked(ui):
    r = ui.post("/admin/login", data={"token": TOKEN, "next": "https://evil.example"}, follow_redirects=False)
    assert r.headers["location"] == "/admin"


def test_logout(authed):
    csrf = csrf_of(authed.get("/admin").text)
    r = authed.post("/admin/logout", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 200 and "Signed out" in r.text
    assert authed.get("/admin", follow_redirects=False).status_code == 303


def test_static_css_served(ui):
    r = ui.get("/admin/static/admin.css")
    assert r.status_code == 200 and "--accent" in r.text


# ---------------------------------------------------------------- pages
def test_overview_counts(authed, seed):
    html = authed.get("/admin").text
    assert "GitHub linked ≥ A2" in html and "Slack linked ≥ A2" in html
    assert 'value="50"' in html  # alice linked out of 2 active people


def test_people_list_with_badges(authed, seed):
    r = authed.get("/admin/people")
    assert r.status_code == 200
    html = r.text
    assert "Alice Chen" in html and "Bob Diaz" in html
    assert "Provider-asserted" in html and "Self-claimed (OAuth)" in html and "Admin manual" in html
    assert "Frozen" in html


def test_people_search_and_filter(authed, seed):
    html = authed.get("/admin/people", params={"q": "ali"}).text
    assert "Alice Chen" in html and "Bob Diaz" not in html
    html = authed.get("/admin/people", params={"status": "deprovisioned"}).text
    assert "Gone Person" in html and "Alice Chen" not in html


def test_person_detail_masks_email(authed, seed):
    r = authed.get(f"/admin/people/{seed['alice'].person_id}")
    assert r.status_code == 200
    html = r.text
    assert "a***@acme.com" in html
    assert "alice@acme.com" not in html
    assert "00u-alice" in html
    assert "Provider-asserted" in html and "Self-claimed (OAuth)" in html
    assert "Who resolved this person" in html and "ci-notifier" in html
    assert "SAML external identity" in html  # link history
    assert "will be notified" in html


def test_person_detail_404(authed):
    assert authed.get("/admin/people/does-not-exist").status_code == 404


def test_revoke_confirm_page(authed, seed):
    pid = seed["alice"].person_id
    r = authed.get(f"/admin/people/{pid}/identities/{seed['gh'].identity_id}/revoke")
    assert r.status_code == 200 and "Revoke GitHub link?" in r.text and "will be notified" in r.text
    assert authed.get(f"/admin/people/{pid}/identities/{seed['bob_gh'].identity_id}/revoke").status_code == 404


def test_deprovision_confirm_page(authed, seed):
    r = authed.get(f"/admin/people/{seed['alice'].person_id}/deprovision")
    assert r.status_code == 200 and "Deprovision Alice Chen?" in r.text and "2 live links" in r.text


def test_unmapped_queue(authed, seed):
    html = authed.get("/admin/queues/unmapped").text
    assert "stray.user" in html
    assert "never auto-linked" in html
    assert "U0STRAY" in html and "Accept as A1" in html
    # github 1001 has an active link, so it is not unmapped
    assert ">alicec<" not in html


def test_conflicts_queue(authed, seed):
    html = authed.get("/admin/queues/conflicts").text
    assert "Existing link holder" in html and "Claimant" in html
    assert "Bob Diaz" in html and "Alice Chen" in html
    assert "keep_existing" in html and "award_claimant" in html and "revoke_both" in html


def test_audit_tabs(authed, seed):
    r = authed.get("/admin/audit")
    assert r.status_code == 200 and "linked" in r.text and "system:sync" in r.text
    r = authed.get("/admin/audit", params={"tab": "access"})
    assert r.status_code == 200 and "ci-notifier" in r.text and "cve-agent" in r.text
    r = authed.get("/admin/audit", params={"tab": "access", "result": "denied"})
    assert "cve-agent" in r.text and "github:acme:1001" not in r.text
    r = authed.get("/admin/audit", params={"tab": "links", "actor": "nobody"})
    assert "No entries match" in r.text


def test_audit_pagination(authed, db):
    db.add_all([AccessLog(client_id="ci", purpose="p", subject_ref=f"github:acme:{n}", result="miss")
                for n in range(120)])
    db.commit()
    html = authed.get("/admin/audit", params={"tab": "access"}).text
    assert "Page 1 of 3" in html and "github:acme:119" in html and "github:acme:0<" not in html
    html = authed.get("/admin/audit", params={"tab": "access", "page": 3}).text
    assert "github:acme:0<" in html


# ---------------------------------------------------------------- CSRF
@pytest.mark.parametrize("path", ["/admin/sync", "/admin/logout", "/admin/suggestions/1/dismiss",
                                  "/admin/conflicts/1/resolve"])
def test_csrf_missing_403(authed, seed, path):
    assert authed.post(path, data={}, follow_redirects=False).status_code == 403
    assert authed.post(path, data={"csrf": "wrong"}, follow_redirects=False).status_code == 403


def test_csrf_missing_403_person_forms(authed, seed):
    pid = seed["alice"].person_id
    for path in (f"/admin/people/{pid}/link", f"/admin/people/{pid}/deprovision",
                 f"/admin/people/{pid}/identities/{seed['gh'].identity_id}/revoke"):
        assert authed.post(path, data={"reason": "x"}, follow_redirects=False).status_code == 403


def test_reason_required_before_service_call(authed, seed):
    pid = seed["alice"].person_id
    csrf = csrf_of(authed.get(f"/admin/people/{pid}").text)
    r = authed.post(f"/admin/people/{pid}/identities/{seed['gh'].identity_id}/revoke",
                    data={"csrf": csrf, "reason": "  "}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].endswith("/revoke")
    assert "reason is required" in authed.get(r.headers["location"]).text


# ---------------------------------------------------------------- mutations (need the services)
def _service(module: str, name: str):
    mod = pytest.importorskip(module)
    if not hasattr(mod, name):
        pytest.skip(f"{module}.{name} not implemented yet")
    return getattr(mod, name)


def _post(client, url, page, data):
    csrf = csrf_of(client.get(page).text)
    r = client.post(url, data={"csrf": csrf, **data}, follow_redirects=False)
    assert r.status_code == 303
    html = client.get(r.headers["location"]).text
    if "not available yet" in html:
        pytest.skip("service not implemented yet")
    return html


def test_revoke_via_ui(authed, seed, db):
    _service("openresolve.services.linking", "revoke_identity")
    pid = seed["alice"].person_id
    html = _post(authed, f"/admin/people/{pid}/identities/{seed['gh'].identity_id}/revoke",
                 f"/admin/people/{pid}", {"reason": "left github org"})
    assert "Link revoked" in html
    db.expire_all()
    assert db.get(Identity, seed["gh"].identity_id).revoked_at is not None


def test_manual_link_via_ui(authed, seed, db):
    _service("openresolve.services.linking", "link_identity")
    pid = seed["bob"].person_id
    html = _post(authed, f"/admin/people/{pid}/link", f"/admin/people/{pid}",
                 {"provider": "slack", "tenant": "", "external_id": "U0BOB", "handle": "bob",
                  "justification": "confirmed in person, TICKET-1"})
    assert "Manual A1 link added" in html
    db.expire_all()
    ident = db.query(Identity).filter_by(person_id=pid, provider="slack").one()
    assert ident.assurance == Assurance.A1 and ident.tenant == "T0ACME"
    assert db.query(LinkEvent).filter_by(person_id=pid, actor="admin:token").count() >= 1


def test_manual_link_requires_justification(authed, seed, db):
    pid = seed["bob"].person_id
    html = _post(authed, f"/admin/people/{pid}/link", f"/admin/people/{pid}",
                 {"provider": "slack", "external_id": "U0BOB", "justification": ""})
    assert "justification is required" in html
    assert db.query(Identity).filter_by(person_id=pid, provider="slack").count() == 0


def test_dismiss_suggestion_via_ui(authed, seed, db):
    _service("openresolve.services.linking", "dismiss_suggestion")
    sid = db.query(Suggestion).one().id
    html = _post(authed, f"/admin/suggestions/{sid}/dismiss", "/admin/queues/unmapped", {})
    assert "Suggestion dismissed" in html
    db.expire_all()
    assert db.get(Suggestion, sid).status == "dismissed"


def test_accept_suggestion_via_ui(authed, seed, db):
    _service("openresolve.services.linking", "accept_suggestion")
    sid = db.query(Suggestion).one().id
    html = _post(authed, f"/admin/suggestions/{sid}/accept", "/admin/queues/unmapped", {"reason": "verified"})
    assert "accepted" in html or "Conflict" in html
    db.expire_all()
    assert db.get(Suggestion, sid).status == "accepted"


def test_resolve_conflict_via_ui(authed, seed, db):
    _service("openresolve.services.linking", "resolve_conflict")
    cid = db.query(Conflict).one().id
    html = _post(authed, f"/admin/conflicts/{cid}/resolve", "/admin/queues/conflicts",
                 {"decision": "keep_existing", "reason": "bob owns it"})
    assert "resolved" in html
    db.expire_all()
    assert db.get(Conflict, cid).status != "open"


def test_deprovision_via_ui(authed, seed, db):
    _service("openresolve.services.lifecycle", "deprovision_person")
    pid = seed["alice"].person_id
    html = _post(authed, f"/admin/people/{pid}/deprovision", f"/admin/people/{pid}/deprovision",
                 {"reason": "left company", "confirm": "yes"})
    assert "deprovisioned" in html.lower()
    db.expire_all()
    assert db.get(Person, pid).status == PersonStatus.deprovisioned


def test_sync_via_ui(authed, seed):
    _service("openresolve.services.sync", "run_sync")
    html = _post(authed, "/admin/sync", "/admin", {})
    assert "Sync finished" in html or "flash-err" in html


def test_overview_shows_anomaly_signals(authed, db):
    pytest.importorskip("openresolve.services.anomaly")
    db.add_all([AccessLog(client_id="scraper", purpose="p", subject_ref=f"github:acme:{n}", result="miss",
                          occurred_at=datetime.now(UTC)) for n in range(25)])
    db.commit()
    html = authed.get("/admin").text
    assert "Anomaly signals" in html and "scraper" in html
    assert "High miss ratio" in html and "Sequential subject lookups" in html
