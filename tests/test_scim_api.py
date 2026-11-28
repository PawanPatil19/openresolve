from sqlalchemy import select

from openresolve.models import Identity, LinkMethod, OutboxEvent, Person, PersonStatus
from openresolve.services import linking
from tests.conftest import ADMIN, SCIM

USER = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "externalId": "00u1alice",
        "userName": "alice.chen@acme.example", "name": {"givenName": "Alice", "familyName": "Chen"},
        "emails": [{"value": "alice.chen@acme.example", "primary": True}], "active": True}


def create(client, **over):
    r = client.post("/scim/v2/Users", json={**USER, **over}, headers=SCIM)
    assert r.status_code == 201, r.text
    return r.json()


def test_auth_required(client):
    assert client.post("/scim/v2/Users", json=USER).status_code == 401
    assert client.post("/scim/v2/Users", json=USER, headers=ADMIN).status_code == 401
    assert client.get("/scim/v2/Users/x", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_create_get_and_duplicate(client, db):
    res = create(client)
    assert res["externalId"] == "00u1alice" and res["active"] is True and res["displayName"] == "Alice C."
    got = client.get(f"/scim/v2/Users/{res['id']}", headers=SCIM).json()
    assert got["id"] == res["id"] and got["userName"] == "alice.chen@acme.example"
    assert client.post("/scim/v2/Users", json=USER, headers=SCIM).status_code == 409
    assert client.get("/scim/v2/Users/missing", headers=SCIM).status_code == 404
    lst = client.get('/scim/v2/Users', params={"filter": 'userName eq "Alice.Chen@acme.example"'},
                     headers=SCIM).json()
    assert lst["totalResults"] == 1
    p = db.get(Person, res["id"])
    assert p.display_name == "Alice C."  # full name is only in the vault


def test_put_updates(client):
    res = create(client)
    r = client.put(f"/scim/v2/Users/{res['id']}", headers=SCIM,
                   json={**USER, "name": {"givenName": "Alicia", "familyName": "Chen"}})
    assert r.status_code == 200 and r.json()["displayName"] == "Alicia C."


def test_patch_active_false_deprovisions(client, db):
    res = create(client)
    linking.link_identity(db, person_id=res["id"], provider="github", tenant="acme", external_id="1",
                          handle="alicec", method=LinkMethod.provider_asserted, actor="system:sync")
    db.commit()
    patch = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
             "Operations": [{"op": "replace", "path": "active", "value": False}]}
    r = client.patch(f"/scim/v2/Users/{res['id']}", json=patch, headers=SCIM)
    assert r.status_code == 200 and r.json()["active"] is False
    db.expire_all()
    assert db.get(Person, res["id"]).status == PersonStatus.deprovisioned
    assert db.scalars(select(Identity)).one().revoked_at is not None
    assert db.scalars(select(OutboxEvent).where(OutboxEvent.type == "person.deprovisioned")).first()
    # active=true does not resurrect a deprovisioned person
    patch2 = {"Operations": [{"op": "Replace", "value": {"active": True}}]}
    r = client.patch(f"/scim/v2/Users/{res['id']}", json=patch2, headers=SCIM)
    assert r.json()["active"] is False


def test_patch_name(client):
    res = create(client)
    r = client.patch(f"/scim/v2/Users/{res['id']}", headers=SCIM,
                     json={"Operations": [{"op": "replace", "path": "name.givenName", "value": "Ally"}]})
    assert r.json()["displayName"] == "Ally C." and r.json()["active"] is True


def test_post_inactive_user_and_delete(client, db):
    res = create(client)
    assert client.delete(f"/scim/v2/Users/{res['id']}", headers=SCIM).status_code == 204
    db.expire_all()
    assert db.get(Person, res["id"]).status == PersonStatus.deprovisioned
    res2 = create(client, externalId="00u2", userName="b@acme.example", active=False)
    assert res2["active"] is False


def test_patch_active_garbage_is_rejected_not_deprovisioned(client, db):
    res = create(client)
    for value in (None, "no", 0, "", {"x": 1}):
        r = client.patch(f"/scim/v2/Users/{res['id']}", headers=SCIM,
                         json={"Operations": [{"op": "replace", "path": "active", "value": value}]})
        assert r.status_code == 400, value
    db.expire_all()
    assert db.get(Person, res["id"]).status == PersonStatus.active
    r = client.patch(f"/scim/v2/Users/{res['id']}", headers=SCIM,
                     json={"Operations": [{"op": "replace", "path": "Active", "value": "False"}]})
    assert r.status_code == 200 and r.json()["active"] is False


def test_put_without_external_id_keeps_subject(client, db):
    res = create(client)
    body = {k: v for k, v in USER.items() if k != "externalId"}
    r = client.put(f"/scim/v2/Users/{res['id']}", headers=SCIM, json={**body, "id": res["id"]})
    assert r.status_code == 200 and r.json()["externalId"] == "00u1alice"
    db.expire_all()
    assert db.get(Person, res["id"]).idp_subject == "00u1alice"
