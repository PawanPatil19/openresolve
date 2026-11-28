import pytest
from sqlalchemy import select

from openresolve.models import Identity, IdentityState, LinkMethod
from openresolve.providers.base import ProviderAccountRecord, set_providers
from openresolve.services import audit, lifecycle, linking
from tests.conftest import ADMIN, SCIM


class FakeProvider:
    def __init__(self, name, tenant, records):
        self.name, self.tenant, self.records = name, tenant, records

    def list_accounts(self):
        return list(self.records)


@pytest.fixture(autouse=True)
def reset_registry():
    yield
    set_providers(None)


def mk(db, subject, given, family):
    p = lifecycle.upsert_person_from_scim(db, {"externalId": subject,
                                               "name": {"givenName": given, "familyName": family},
                                               "emails": [{"value": f"{subject}@acme.example"}]})
    db.commit()
    return p


@pytest.mark.parametrize("method,path", [("get", "/admin/api/people"), ("get", "/admin/api/queues/unmapped"),
                                         ("post", "/admin/api/sync"), ("get", "/admin/api/audit/links")])
def test_auth_rejections(client, method, path):
    assert getattr(client, method)(path).status_code == 401
    assert getattr(client, method)(path, headers=SCIM).status_code == 401


def test_people_list_filter_and_detail(client, db):
    a, b = mk(db, "a", "Alice", "Chen"), mk(db, "b", "Bob", "Martinez")
    lifecycle.suspend_person(db, b.person_id, actor="admin:x", reason="leave")
    audit.record_access(db, client_id="ci-notifier", purpose="ci", subject_ref="github:acme:1", result="hit",
                        person_id=a.person_id)
    db.commit()
    assert client.get("/admin/api/people", headers=ADMIN).json()["total"] == 2
    items = client.get("/admin/api/people?q=ali", headers=ADMIN).json()["items"]
    assert [p["display_name"] for p in items] == ["Alice C."]
    sus = client.get("/admin/api/people?status=suspended", headers=ADMIN).json()["items"]
    assert [p["person_id"] for p in sus] == [b.person_id]
    detail = client.get(f"/admin/api/people/{a.person_id}", headers=ADMIN).json()
    assert detail["resolved_by"][0]["client_id"] == "ci-notifier"
    assert client.get("/admin/api/people/nope", headers=ADMIN).status_code == 404


def test_admin_link_requires_reason_and_revoke(client, db):
    a = mk(db, "a", "Alice", "Chen")
    url = f"/admin/api/people/{a.person_id}/links"
    body = {"provider": "github", "external_id": "77", "handle": "alicec"}
    assert client.post(url, json={**body, "reason": ""}, headers=ADMIN).status_code == 400
    assert client.post(url, json=body, headers=ADMIN).status_code == 422
    r = client.post(url, json={**body, "reason": "verified on call"}, headers=ADMIN).json()
    assert r["result"] == "linked" and r["identity"]["assurance"] == "A1" and r["identity"]["tenant"] == "acme"
    iid = r["identity"]["identity_id"]
    assert client.post(f"/admin/api/identities/{iid}/revoke", json={}, headers=ADMIN).status_code == 400
    rv = client.post(f"/admin/api/identities/{iid}/revoke", json={"reason": "wrong"}, headers=ADMIN).json()
    assert rv["revoked_at"] is not None
    detail = client.get(f"/admin/api/people/{a.person_id}", headers=ADMIN).json()
    assert detail["identities"][0]["revoked_at"] is not None
    assert {e["action"] for e in detail["link_events"]} >= {"linked", "revoked"}
    events = client.get("/admin/api/audit/links?limit=1", headers=ADMIN).json()
    assert events["items"][0]["action"] == "revoked" and events["total"] >= 2


def test_link_to_inactive_person_is_400(client, db):
    a = mk(db, "a", "Alice", "Chen")
    lifecycle.deprovision_person(db, a.person_id, actor="admin:x", reason="left")
    db.commit()
    r = client.post(f"/admin/api/people/{a.person_id}/links", headers=ADMIN,
                    json={"provider": "github", "external_id": "1", "reason": "x"})
    assert r.status_code == 400


def test_conflict_queue_and_resolve(client, db):
    a, b = mk(db, "a", "Alice", "Chen"), mk(db, "b", "Bob", "Martinez")
    linking.link_identity(db, person_id=a.person_id, provider="github", tenant="acme", external_id="1",
                          handle="x", method=LinkMethod.provider_asserted, actor="system:sync")
    db.commit()
    r = client.post(f"/admin/api/people/{b.person_id}/links", headers=ADMIN,
                    json={"provider": "github", "external_id": "1", "reason": "Bob says it's his"}).json()
    assert r["result"] == "conflict"
    (c,) = client.get("/admin/api/queues/conflicts", headers=ADMIN).json()["items"]
    assert c["existing_identity"]["state"] == "frozen" and c["claimant_person_id"] == b.person_id
    bad = client.post(f"/admin/api/conflicts/{c['id']}/resolve", headers=ADMIN, json={"decision": "x", "reason": "y"})
    assert bad.status_code == 400
    ok = client.post(f"/admin/api/conflicts/{c['id']}/resolve", headers=ADMIN,
                     json={"decision": "award_claimant", "reason": "badge check"})
    assert ok.status_code == 200 and ok.json()["status"] == "resolved"
    live = db.scalars(select(Identity).where(Identity.revoked_at.is_(None))).one()
    assert live.person_id == b.person_id and live.state == IdentityState.active
    assert client.get("/admin/api/queues/conflicts", headers=ADMIN).json()["items"] == []


def test_sync_unmapped_queue_and_suggestions(client, db):
    dan = mk(db, "00u4", "Dan", "Kowalski")
    set_providers({"github": FakeProvider("github", "acme", [
        ProviderAccountRecord("github", "acme", "4", "dkowal-dev", display_name="Dan Kowalski"),
        ProviderAccountRecord("github", "acme", "9", "ci-bot", is_bot=True),
        ProviderAccountRecord("github", "acme", "8", "rando", display_name="")])})
    stats = client.post("/admin/api/sync", headers=ADMIN).json()
    assert stats["github"]["seen"] == 3 and stats["github"]["linked"] == 0
    q = client.get("/admin/api/queues/unmapped?provider=github", headers=ADMIN).json()
    assert {a["handle"] for a in q["accounts"]} == {"dkowal-dev", "rando"}
    assert [p["person_id"] for p in q["people_without_link"]["github"]] == [dan.person_id]
    (s,) = client.get("/admin/api/suggestions", headers=ADMIN).json()["items"]
    assert client.post(f"/admin/api/suggestions/{s['id']}/accept", json={}, headers=ADMIN).status_code == 400
    r = client.post(f"/admin/api/suggestions/{s['id']}/accept", json={"reason": "Dan confirmed"}, headers=ADMIN)
    assert r.json()["identity"]["assurance"] == "A1"
    q = client.get("/admin/api/queues/unmapped?provider=github", headers=ADMIN).json()
    assert {a["handle"] for a in q["accounts"]} == {"rando"}
    assert client.get("/admin/api/suggestions", headers=ADMIN).json()["items"] == []


def test_dismiss_suggestion_and_deprovision(client, db):
    dan = mk(db, "00u4", "Dan", "Kowalski")
    set_providers({"github": FakeProvider("github", "acme", [
        ProviderAccountRecord("github", "acme", "4", "dkowal-dev", display_name="Dan Kowalski")])})
    client.post("/admin/api/sync", headers=ADMIN)
    (s,) = client.get("/admin/api/suggestions", headers=ADMIN).json()["items"]
    assert client.post(f"/admin/api/suggestions/{s['id']}/dismiss", headers=ADMIN).json()["status"] == "dismissed"
    client.post("/admin/api/sync", headers=ADMIN)
    assert client.get("/admin/api/suggestions", headers=ADMIN).json()["items"] == []  # not re-suggested
    url = f"/admin/api/people/{dan.person_id}/deprovision"
    assert client.post(url, json={}, headers=ADMIN).status_code == 400
    assert client.post(url, json={"reason": "left"}, headers=ADMIN).json()["status"] == "deprovisioned"


def test_audit_access_pagination(client, db):
    for i in range(5):
        audit.record_access(db, client_id="ci-notifier", purpose="ci", subject_ref=f"github:acme:{i}", result="miss")
    db.commit()
    page = client.get("/admin/api/audit/access?limit=2&offset=1", headers=ADMIN).json()
    assert page["total"] == 5 and [r["subject_ref"] for r in page["items"]] == ["github:acme:3", "github:acme:2"]

