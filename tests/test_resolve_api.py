"""Resolve API tests. Data is created directly with ORM models; app includes only the resolve router."""
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from openresolve.api import resolve as resolve_api
from openresolve.crypto import email_hmac, encrypt
from openresolve.models import (
    AccessLog,
    Assurance,
    Identity,
    IdentityState,
    LinkMethod,
    Person,
    PersonStatus,
    PiiVault,
    ProviderAccount,
)
from openresolve.services.anomaly import scan_signals
from openresolve.services.policy import Client, ClientRegistry, load_registry, set_registry
from openresolve.services.quotas import SlidingWindowLimiter, set_limiter
from tests.conftest import CI, CVE

METHOD = {"A1": LinkMethod.admin_manual, "A2": LinkMethod.self_claim_oauth, "A3": LinkMethod.provider_asserted}
NF = {"detail": "not_found"}


@pytest.fixture(autouse=True)
def policy():
    set_registry(load_registry())
    set_limiter(SlidingWindowLimiter())
    yield
    set_registry(None)


@pytest.fixture
def api():
    app = FastAPI()
    app.include_router(resolve_api.router)
    with TestClient(app) as c:
        yield c


def make_person(db, n=1, status=PersonStatus.active) -> Person:
    p = Person(idp_issuer="https://idp.example.com", idp_subject=f"sub-{n}", display_name=f"P{n}", status=status)
    db.add(p)
    db.flush()
    return p


def link(db, person, provider, external_id, assurance="A3", *, tenant=None, handle=None,
         state=IdentityState.active, revoked=False, verified_at=None) -> Identity:
    i = Identity(person_id=person.person_id, provider=provider,
                 tenant=tenant or {"github": "acme", "slack": "T0ACME"}[provider],
                 external_id=external_id, handle=handle, link_method=METHOD[assurance],
                 assurance=Assurance(assurance), state=state,
                 verified_at=verified_at or datetime.now(UTC),
                 revoked_at=datetime.now(UTC) if revoked else None)
    db.add(i)
    db.flush()
    return i


def seed_alice(db, gh="A3", sl="A3"):
    p = make_person(db)
    link(db, p, "github", "12345", gh, handle="alice-gh")
    link(db, p, "slack", "U0XYZ", sl, handle="alice")
    db.commit()
    return p


def body(frm="github:acme:12345", **kw):
    return {"from": frm, "to": "slack", "purpose": "ci-failure-notification", **kw}


def logs(db):
    db.expire_all()
    return db.scalars(select(AccessLog).order_by(AccessLog.id)).all()


# --- single resolve -------------------------------------------------------------------------

def test_hit_long_ref(api, db):
    p = seed_alice(db, gh="A3", sl="A2")
    r = api.post("/v1/resolve", json=body(), headers=CI)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["ref"] == "slack:T0ACME:U0XYZ"
    assert data["handle"] == "alice"
    assert data["assurance"] == "A2"  # min(source, target)
    assert data["fresh_until"].endswith("Z")
    fresh = datetime.strptime(data["fresh_until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert timedelta(minutes=14) < fresh - datetime.now(UTC) <= timedelta(minutes=15)
    assert "person_id" not in data
    [row] = logs(db)
    assert (row.result, row.person_id, row.client_id, row.subject_ref) == \
        ("hit", p.person_id, "ci-notifier", "github:acme:12345")


def test_hit_short_ref(api, db):
    seed_alice(db)
    r = api.post("/v1/resolve", json=body("github:12345"), headers=CI)
    assert r.status_code == 200
    assert r.json()["ref"] == "slack:T0ACME:U0XYZ"
    assert logs(db)[0].subject_ref == "github:acme:12345"


def test_picks_highest_assurance_then_most_recent(api, db):
    p = make_person(db)
    link(db, p, "github", "1", "A3")
    old = datetime.now(UTC) - timedelta(days=3)
    link(db, p, "slack", "UOLD", "A2", verified_at=old)
    link(db, p, "slack", "UNEW", "A2", tenant="T0OTHER")
    db.commit()
    assert api.post("/v1/resolve", json=body("github:1"), headers=CI).json()["ref"] == "slack:T0OTHER:UNEW"
    link(db, p, "slack", "UBEST", "A3", verified_at=old)
    db.commit()
    assert api.post("/v1/resolve", json=body("github:1"), headers=CI).json()["ref"] == "slack:T0ACME:UBEST"


def test_client_floor_rejects_a1(api, db):
    seed_alice(db, gh="A3", sl="A1")
    r = api.post("/v1/resolve", json=body(), headers=CI)
    assert (r.status_code, r.json()) == (404, NF)
    assert logs(db)[0].result == "miss"


def test_source_link_below_floor(api, db):
    seed_alice(db, gh="A1", sl="A3")
    assert api.post("/v1/resolve", json=body(), headers=CI).status_code == 404


def test_request_may_raise_not_lower_floor(api, db):
    seed_alice(db, gh="A3", sl="A2")
    assert api.post("/v1/resolve", json=body(min_assurance="A3"), headers=CI).status_code == 404
    assert api.post("/v1/resolve", json=body(min_assurance="A1"), headers=CI).status_code == 200
    db.query(Identity).filter_by(provider="slack").update({"assurance": Assurance.A1})
    db.commit()
    assert api.post("/v1/resolve", json=body(min_assurance="A1"), headers=CI).status_code == 404


def test_cve_agent_requires_a3(api, db):
    seed_alice(db, gh="A3", sl="A2")
    b = body(purpose="vuln-owner-lookup")
    assert api.post("/v1/resolve", json=b, headers=CVE).status_code == 404


@pytest.mark.parametrize("override", [
    {"purpose": "marketing"},                       # purpose not granted
    {"to": "github", "from": "slack:T0ACME:U0XYZ"},  # pair not allowed
    {"to": "jira"},
])
def test_denied_is_indistinguishable(api, db, override):
    seed_alice(db)
    r = api.post("/v1/resolve", json={**body(), **override}, headers=CI)
    miss = api.post("/v1/resolve", json=body("github:acme:99999"), headers=CI)
    assert r.status_code == miss.status_code == 404
    assert r.content == miss.content == b'{"detail":"not_found"}'
    assert [row.result for row in logs(db)] == ["denied", "miss"]
    assert logs(db)[0].person_id is None


@pytest.mark.parametrize("case", ["revoked_src", "revoked_tgt", "frozen_src", "frozen_tgt",
                                  "deprovisioned", "suspended"])
def test_unresolvable_states(api, db, case):
    p = make_person(db, status={"deprovisioned": PersonStatus.deprovisioned,
                                "suspended": PersonStatus.suspended}.get(case, PersonStatus.active))
    link(db, p, "github", "12345", revoked=case == "revoked_src",
         state=IdentityState.frozen if case == "frozen_src" else IdentityState.active)
    link(db, p, "slack", "U0XYZ", revoked=case == "revoked_tgt",
         state=IdentityState.frozen if case == "frozen_tgt" else IdentityState.active)
    db.commit()
    r = api.post("/v1/resolve", json=body(), headers=CI)
    assert (r.status_code, r.json()) == (404, NF)
    assert logs(db)[0].result == "miss"


def test_revoked_then_relinked_to_other_person(api, db):
    a, b = make_person(db, 1), make_person(db, 2)
    link(db, a, "github", "12345", revoked=True)
    link(db, a, "slack", "UA")
    link(db, b, "github", "12345")
    link(db, b, "slack", "UB")
    db.commit()
    assert api.post("/v1/resolve", json=body(), headers=CI).json()["ref"] == "slack:T0ACME:UB"


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic x"}])
def test_401(api, headers):
    r = api.post("/v1/resolve", json=body(), headers=headers)
    assert r.status_code == 401


@pytest.mark.parametrize("frm", ["github", "github:a:b:c", "jira:123", "github:acme:12 3", "", "github::1"])
def test_bad_ref_422(api, frm):
    assert api.post("/v1/resolve", json=body(frm), headers=CI).status_code == 422


def test_bad_min_assurance_422(api):
    assert api.post("/v1/resolve", json=body(min_assurance="A0"), headers=CI).status_code == 422


def test_quota_429(api, db):
    set_registry(ClientRegistry([Client(id="tiny", purposes=frozenset({"p"}), allow=frozenset({("github", "slack")}),
                                        min_assurance="A2", per_minute=2, dev_token="tiny-token")]))
    seed_alice(db)
    h = {"Authorization": "Bearer tiny-token"}
    b = body(purpose="p")
    assert [api.post("/v1/resolve", json=b, headers=h).status_code for _ in range(3)] == [200, 200, 429]
    r = api.post("/v1/resolve", json=b, headers=h)
    assert r.status_code == 429 and 1 <= int(r.headers["Retry-After"]) <= 60
    assert [row.result for row in logs(db)] == ["hit", "hit", "throttled", "throttled"]


# --- batch ------------------------------------------------------------------------------------

def batch(subjects, **kw):
    return {"to": "slack", "purpose": "ci-failure-notification", "subjects": subjects, **kw}


def test_batch_route_with_colon_and_ordering(api, db):
    a = seed_alice(db)
    b = make_person(db, 2)
    link(db, b, "github", "222")
    link(db, b, "slack", "UBOB", handle="bob")
    db.commit()
    r = api.post("/v1/resolve:batch", json=batch(["github:222", "github:acme:404", "github:acme:12345"]), headers=CI)
    assert r.status_code == 200, r.text
    res = r.json()["results"]
    assert [x and x["ref"] for x in res] == ["slack:T0ACME:UBOB", None, "slack:T0ACME:U0XYZ"]
    assert [(row.result, row.person_id) for row in logs(db)] == \
        [("hit", b.person_id), ("miss", None), ("hit", a.person_id)]


def test_batch_max_50(api):
    assert api.post("/v1/resolve:batch", json=batch([f"github:{i}" for i in range(51)]), headers=CI).status_code == 422
    assert api.post("/v1/resolve:batch", json=batch([]), headers=CI).status_code == 422
    assert api.post("/v1/resolve:batch", json=batch([f"github:{i}" for i in range(50)]), headers=CI).status_code == 200


def test_batch_bad_ref_422(api):
    assert api.post("/v1/resolve:batch", json=batch(["github:1", "nope"]), headers=CI).status_code == 422


def test_batch_denied_uniform_404(api, db):
    seed_alice(db)
    r = api.post("/v1/resolve:batch", json=batch(["github:12345"], purpose="marketing"), headers=CI)
    assert (r.status_code, r.json()) == (404, NF)
    assert [row.result for row in logs(db)] == ["denied"]


def test_batch_401(api):
    assert api.post("/v1/resolve:batch", json=batch(["github:1"])).status_code == 401


def test_batch_quota_counts_each_subject(api, db):
    set_registry(ClientRegistry([Client(id="tiny", purposes=frozenset({"p"}), allow=frozenset({("github", "slack")}),
                                        per_minute=5, dev_token="tiny-token")]))
    h = {"Authorization": "Bearer tiny-token"}
    assert api.post("/v1/resolve:batch", json=batch([f"github:{i}" for i in range(4)], purpose="p"),
                    headers=h).status_code == 200
    r = api.post("/v1/resolve:batch", json=batch(["github:8", "github:9"], purpose="p"), headers=h)
    assert r.status_code == 429 and "Retry-After" in r.headers
    assert api.post("/v1/resolve", json=body("github:7", purpose="p"), headers=h).status_code == 404  # 5th unit


# --- anomaly ----------------------------------------------------------------------------------

def test_anomaly_signals(api, db):
    seed_alice(db)
    for i in range(1000, 1025):  # 25 sequential misses
        api.post("/v1/resolve", json=body(f"github:{i}"), headers=CI)
    for _ in range(3):
        api.post("/v1/resolve", json=body(), headers=CI)
    signals = {s["signal"]: s for s in scan_signals(db)}
    assert signals["high_miss_ratio"]["client_id"] == "ci-notifier"
    assert signals["high_miss_ratio"]["calls"] == 28
    assert signals["sequential_subjects"]["run_length"] == 25
    assert scan_signals(db, now=datetime.now(UTC) + timedelta(minutes=30)) == []


def test_anomaly_quiet_for_normal_traffic(api, db):
    seed_alice(db)
    for _ in range(25):
        api.post("/v1/resolve", json=body(), headers=CI)
    assert scan_signals(db) == []


# --- emails -----------------------------------------------------------------------------------

def _email_client(email: bool) -> dict[str, str]:
    allow = frozenset({("github", "google"), ("github", "microsoft"), ("github", "slack")})
    set_registry(ClientRegistry([Client(id="mailer", purposes=frozenset({"p"}), allow=allow,
                                        dev_token="mailer-token", email=email)]))
    return {"Authorization": "Bearer mailer-token"}


def _account(db, provider, tenant, external_id, handle, verified_email=None):
    db.add(ProviderAccount(provider=provider, tenant=tenant, external_id=external_id, handle=handle,
                           email_hmac=email_hmac(verified_email) if verified_email else None))


def _seed_mail_person(db, *, ms_mail="alice@acme.onmicrosoft.com"):
    """Alice with a Google account (primary email verified by sync) and an Entra member account."""
    p = seed_alice(db)
    db.add(PiiVault(person_id=p.person_id, email_hmac=email_hmac("alice@acme.com"),
                    email_ciphertext=encrypt("alice@acme.com")))
    link(db, p, "google", "1048712", tenant="acme.com", handle="alice@acme.com")
    _account(db, "google", "acme.com", "1048712", "alice@acme.com", verified_email="alice@acme.com")
    link(db, p, "microsoft", "oid-1", tenant="tid-1", handle="alice@acme.onmicrosoft.com")
    _account(db, "microsoft", "tid-1", "oid-1", "alice@acme.onmicrosoft.com", verified_email=ms_mail)
    db.commit()
    return p


def _resolve(api, h, to):
    r = api.post("/v1/resolve", json={**body(purpose="p"), "to": to}, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("to", ["google", "microsoft"])
def test_email_handle_hidden_by_default(api, db, to):
    _seed_mail_person(db)
    h = _email_client(email=False)
    r = api.post("/v1/resolve", json={**body(purpose="p"), "to": to}, headers=h)
    assert r.status_code == 200
    assert (r.json()["handle"], r.json()["email"]) == (None, None)
    assert "@" not in r.text
    rb = api.post("/v1/resolve:batch", json=batch(["github:12345"], purpose="p", to=to), headers=h)
    assert rb.status_code == 200 and rb.json()["results"][0] is not None
    assert "@" not in rb.text


@pytest.mark.parametrize(("to", "addr"), [("google", "alice@acme.com"),
                                          ("microsoft", "alice@acme.onmicrosoft.com")])
def test_email_field_for_allowed_client(api, db, to, addr):
    _seed_mail_person(db)
    h = _email_client(email=True)
    data = api.post("/v1/resolve", json={**body(purpose="p"), "to": to}, headers=h).json()
    assert (data["handle"], data["email"]) == (None, addr)
    rb = api.post("/v1/resolve:batch", json=batch(["github:12345"], purpose="p", to=to), headers=h)
    [res] = rb.json()["results"]
    assert (res["handle"], res["email"]) == (None, addr)


def test_microsoft_email_is_the_mailbox_not_the_upn(api, db):
    # UPN differs from the mailbox; the mailbox is the person's IdP email, so it can be recovered.
    _seed_mail_person(db, ms_mail="alice@acme.com")
    data = _resolve(api, _email_client(email=True), "microsoft")
    assert (data["handle"], data["email"]) == (None, "alice@acme.com")


def test_microsoft_unknown_mailbox_gives_no_email(api, db):
    # Mailbox differs from both the UPN and the person's email: its plaintext is not stored, so null.
    _seed_mail_person(db, ms_mail="a.chen@acme.com")
    data = _resolve(api, _email_client(email=True), "microsoft")
    assert (data["handle"], data["email"]) == (None, None)


def test_microsoft_guest_gives_no_email(api, db):
    p = seed_alice(db)
    upn = "alice_gmail.com#EXT#@acme.onmicrosoft.com"
    link(db, p, "microsoft", "oid-g", tenant="tid-1", handle=upn)
    _account(db, "microsoft", "tid-1", "oid-g", upn)  # sync records no verified email for guests
    db.commit()
    data = _resolve(api, _email_client(email=True), "microsoft")
    assert (data["handle"], data["email"]) == (None, None)


def test_self_claimed_account_without_directory_record_gives_no_email(api, db):
    p = seed_alice(db)
    link(db, p, "google", "g-personal", tenant="consumer", handle="alice.codes@gmail.com")
    db.commit()
    data = _resolve(api, _email_client(email=True), "google")
    assert (data["handle"], data["email"]) == (None, None)


def test_non_email_microsoft_handle_is_kept(api, db):
    p = seed_alice(db)
    link(db, p, "microsoft", "oid-2", tenant="9188040d", handle="+15550100")  # phone preferred_username
    db.commit()
    data = _resolve(api, _email_client(email=False), "microsoft")
    assert (data["handle"], data["email"]) == ("+15550100", None)


def test_non_email_handles_unchanged(api, db):
    _seed_mail_person(db)
    h = _email_client(email=True)
    data = api.post("/v1/resolve", json=body(purpose="p"), headers=h).json()
    assert (data["handle"], data["email"]) == ("alice", None)


def test_email_like_handle_on_other_provider_hidden(api, db):
    p = make_person(db)
    link(db, p, "github", "12345")
    link(db, p, "slack", "U0XYZ", handle="alice@acme.com")  # e.g. typed in by an admin
    db.commit()
    data = api.post("/v1/resolve", json=body(), headers=CI).json()
    assert (data["handle"], data["email"]) == (None, None)
    h = _email_client(email=True)  # not passed on as an email either
    data = api.post("/v1/resolve", json=body(purpose="p"), headers=h).json()
    assert (data["handle"], data["email"]) == (None, None)


def test_access_log_has_no_email(api, db):
    _seed_mail_person(db)
    h = _email_client(email=True)
    assert api.post("/v1/resolve", json={**body(purpose="p"), "to": "google"}, headers=h).status_code == 200
    assert [row.subject_ref for row in logs(db)] == ["github:acme:12345"]
