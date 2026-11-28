"""GET /v1/events: the identity change feed built from the outbox."""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from openresolve.api import events as events_api
from openresolve.models import AccessLog, LinkMethod, OutboxEvent
from openresolve.services import lifecycle, linking
from openresolve.services.policy import Client, ClientRegistry, load_registry, set_registry
from openresolve.services.quotas import SlidingWindowLimiter, set_limiter
from tests.conftest import CI, CVE

NF = {"detail": "not_found"}
SCIM_USER = {"externalId": "00uEVT", "userName": "dana.lee@acme.example",
             "name": {"givenName": "Dana", "familyName": "Lee"},
             "emails": [{"value": "dana.lee@acme.example", "primary": True}]}


@pytest.fixture(autouse=True)
def policy():
    set_registry(load_registry())
    set_limiter(SlidingWindowLimiter())
    yield
    set_registry(None)


@pytest.fixture
def api():
    app = FastAPI()
    app.include_router(events_api.router)
    with TestClient(app) as c:
        yield c


def _person_with_links(db, subject="00uEVT"):
    p = lifecycle.upsert_person_from_scim(db, {**SCIM_USER, "externalId": subject})
    gh = linking.link_identity(db, person_id=p.person_id, provider="github", tenant="acme", external_id="5000",
                               handle="dana-gh", method=LinkMethod.provider_asserted, actor="system:sync")
    sl = linking.link_identity(db, person_id=p.person_id, provider="slack", tenant="T0ACME", external_id="U0DANA",
                               handle="dana", method=LinkMethod.self_claim_oauth, actor="user:x")
    db.commit()
    return p, gh, sl


def _feed(api, headers=CI, **params):
    r = api.get("/v1/events", params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic x"}])
def test_401(api, headers):
    assert api.get("/v1/events", headers=headers).status_code == 401


def test_not_enabled_is_uniform_404(api, db):
    _person_with_links(db)
    r = api.get("/v1/events", headers=CVE)  # cve-agent has no `events: true`
    assert (r.status_code, r.content) == (404, b'{"detail":"not_found"}')
    [row] = db.scalars(select(AccessLog)).all()
    assert (row.client_id, row.purpose, row.result, row.person_id) == ("cve-agent", "events", "denied", None)


def test_empty_feed(api):
    assert _feed(api) == {"events": [], "next": 0}
    assert _feed(api, after=7) == {"events": [], "next": 7}


def test_linked_events_and_access_log(api, db):
    _person_with_links(db)
    data = _feed(api)
    assert [(e["type"], e["refs"]) for e in data["events"]] == [
        ("identity.linked", ["github:acme:5000"]),
        ("identity.linked", ["slack:T0ACME:U0DANA"]),
    ]
    assert data["next"] == data["events"][-1]["id"]
    assert all(e["occurred_at"].endswith("Z") for e in data["events"])
    db.expire_all()
    [row] = db.scalars(select(AccessLog)).all()
    assert (row.client_id, row.purpose, row.subject_ref, row.result) == \
        ("ci-notifier", "events", "events:after=0", "hit")


def test_internal_event_types_are_hidden(api, db):
    _person_with_links(db)
    types = {e.type for e in db.scalars(select(OutboxEvent))}
    assert {"person.created", "person.notify"} <= types  # present in the outbox ...
    assert {e["type"] for e in _feed(api)["events"]} == {"identity.linked"}  # ... but not in the feed


def test_pagination_and_cursor(api, db):
    _person_with_links(db)
    p2 = lifecycle.upsert_person_from_scim(db, {**SCIM_USER, "externalId": "sub-b"})
    for i in range(4):
        linking.link_identity(db, person_id=p2.person_id, provider="github", tenant="acme",
                              external_id=f"90{i}", handle=None, method=LinkMethod.provider_asserted,
                              actor="system:sync")
    db.commit()
    all_ids = [e["id"] for e in _feed(api, limit=500)["events"]]
    assert len(all_ids) == 6 and all_ids == sorted(all_ids)

    seen, cursor = [], 0
    while True:
        page = _feed(api, after=cursor, limit=4)
        assert len(page["events"]) <= 4
        if not page["events"]:
            assert page["next"] == cursor
            break
        seen += [e["id"] for e in page["events"]]
        cursor = page["next"]
    assert seen == all_ids
    # Reading never consumes: the outbox is not marked delivered, a second consumer sees everything.
    db.expire_all()
    assert all(e.delivered_at is None for e in db.scalars(select(OutboxEvent)))
    assert [e["id"] for e in _feed(api)["events"]] == all_ids


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 501}, {"after": -1}, {"after": "x"}])
def test_bad_params_422(api, params):
    assert api.get("/v1/events", params=params, headers=CI).status_code == 422


def test_revoked_and_deprovisioned_refs(api, db):
    p, gh, sl = _person_with_links(db)
    cursor = _feed(api)["next"]
    linking.revoke_identity(db, sl.identity_id, actor="admin:x", reason="wrong account")
    linking.link_identity(db, person_id=p.person_id, provider="slack", tenant="T0ACME", external_id="U0NEW",
                          handle="dana", method=LinkMethod.self_claim_oauth, actor="user:x")
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    db.commit()
    events = _feed(api, after=cursor)["events"]
    assert [(e["type"], sorted(e["refs"])) for e in events] == [
        ("identity.revoked", ["slack:T0ACME:U0DANA"]),
        ("identity.linked", ["slack:T0ACME:U0NEW"]),
        ("identity.revoked", ["github:acme:5000"]),
        ("identity.revoked", ["slack:T0ACME:U0NEW"]),
        ("person.deprovisioned", ["github:acme:5000", "slack:T0ACME:U0NEW"]),
    ]


def test_deprovisioned_legacy_payload_without_refs(api, db):
    p, gh, sl = _person_with_links(db)
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    db.commit()
    ev = db.scalars(select(OutboxEvent).where(OutboxEvent.type == "person.deprovisioned")).one()
    ev.payload = {"person_id": p.person_id, "revoked_identity_ids": [gh.identity_id, sl.identity_id]}
    db.commit()
    [dep] = [e for e in _feed(api)["events"] if e["type"] == "person.deprovisioned"]
    assert dep["refs"] == ["github:acme:5000", "slack:T0ACME:U0DANA"]


def test_no_pii_or_person_ids(api, db):
    p, _, _ = _person_with_links(db)
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    db.commit()
    r = api.get("/v1/events", headers=CI)
    for e in r.json()["events"]:
        assert set(e) == {"id", "type", "refs", "occurred_at"}
    raw = r.text.lower()
    for secret in (p.person_id, "dana.lee", "dana lee", "dana l.", "00uevt", "@acme", "left", "admin:"):
        assert secret.lower() not in raw, secret
    assert "person_id" not in json.dumps(r.json())


def test_quota_one_unit_per_call(api, db):
    set_registry(ClientRegistry([Client(id="tiny", purposes=frozenset(), allow=frozenset(), per_minute=2,
                                        dev_token="tiny-token", events=True)]))
    h = {"Authorization": "Bearer tiny-token"}
    assert [api.get("/v1/events", params={"limit": 500}, headers=h).status_code for _ in range(3)] == \
        [200, 200, 429]
    r = api.get("/v1/events", headers=h)
    assert r.status_code == 429 and 1 <= int(r.headers["Retry-After"]) <= 60
    assert r.json() == {"detail": "rate_limited"}
    db.expire_all()
    assert [row.result for row in db.scalars(select(AccessLog).order_by(AccessLog.id))] == \
        ["hit", "hit", "throttled", "throttled"]


def test_events_flag_in_clients_yaml():
    registry = load_registry()
    assert registry.clients["ci-notifier"].events is True
    assert registry.clients["cve-agent"].events is False


def test_events_flag_must_be_bool(tmp_path):
    f = tmp_path / "clients.yaml"
    f.write_text("clients:\n  - {id: x, purposes: [p], events: 'yes'}\n")
    with pytest.raises(ValueError, match="events"):
        load_registry(f)


# --- per-client filtering ---------------------------------------------------------------------------

def _registry(*pairs):
    set_registry(ClientRegistry([Client(id="feed", purposes=frozenset({"p"}), allow=frozenset(pairs),
                                        per_minute=600, dev_token="feed-token", events=True)]))
    return {"Authorization": "Bearer feed-token"}


def _link(db, person_id, provider, tenant, ext):
    return linking.link_identity(db, person_id=person_id, provider=provider, tenant=tenant, external_id=ext,
                                 handle=None, method=LinkMethod.provider_asserted, actor="system:sync")


def test_feed_only_serves_refs_of_allowed_providers(api, db):
    h = _registry(("github", "slack"))
    p, _, _ = _person_with_links(db)
    _link(db, p.person_id, "google", "acme.com", "g-dana")
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    db.commit()
    events = _feed(api, headers=h)["events"]
    assert all(not r.startswith("google:") for e in events for r in e["refs"])
    assert [e["refs"] for e in events if e["type"] == "person.deprovisioned"] == \
        [["github:acme:5000", "slack:T0ACME:U0DANA"]]
    nothing = _registry(("microsoft", "slack"))
    assert [e["refs"] for e in _feed(api, headers=nothing)["events"]] == \
        [["slack:T0ACME:U0DANA"], ["slack:T0ACME:U0DANA"], ["slack:T0ACME:U0DANA"]]  # linked, revoked, cascade


def test_person_event_never_groups_refs_the_client_cannot_relate(api, db):
    h = _registry(("github", "slack"), ("github", "google"))
    p = lifecycle.upsert_person_from_scim(db, SCIM_USER)
    _link(db, p.person_id, "slack", "T0ACME", "U0DANA")
    _link(db, p.person_id, "google", "acme.com", "g-dana")
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    db.commit()
    dep = [e for e in _feed(api, headers=h)["events"] if e["type"] == "person.deprovisioned"]
    assert [e["refs"] for e in dep] == [["google:acme.com:g-dana"], ["slack:T0ACME:U0DANA"]]
    assert dep[0]["id"] == dep[1]["id"]


def test_suspend_and_reactivate_are_in_the_feed_with_refs(api, db):
    p, _, _ = _person_with_links(db)
    cursor = _feed(api)["next"]
    lifecycle.suspend_person(db, p.person_id, actor="admin:x", reason="leave")
    lifecycle.reactivate_person(db, p.person_id, actor="admin:x", reason="back")
    db.commit()
    assert [(e["type"], e["refs"]) for e in _feed(api, after=cursor)["events"]] == [
        ("person.suspended", ["github:acme:5000", "slack:T0ACME:U0DANA"]),
        ("person.reactivated", ["github:acme:5000", "slack:T0ACME:U0DANA"]),
    ]


# --- settle window ----------------------------------------------------------------------------------

def test_recent_events_wait_for_the_settle_window(api, db, monkeypatch):
    from datetime import UTC, datetime, timedelta

    from openresolve.config import settings

    _person_with_links(db)
    monkeypatch.setattr(settings, "events_settle_seconds", 60)
    assert _feed(api) == {"events": [], "next": 0}
    rows = db.scalars(select(OutboxEvent).where(OutboxEvent.type == "identity.linked")
                      .order_by(OutboxEvent.id)).all()
    rows[0].created_at = datetime.now(UTC) - timedelta(minutes=5)  # first settled, second still young
    db.commit()
    data = _feed(api)
    assert [e["id"] for e in data["events"]] == [rows[0].id] and data["next"] == rows[0].id
