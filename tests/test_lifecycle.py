import pytest
from sqlalchemy import select

from openresolve.config import settings
from openresolve.crypto import decrypt, email_hmac
from openresolve.models import IdentityState, LinkEvent, LinkMethod, OutboxEvent, PersonStatus, Suggestion
from openresolve.services import lifecycle, linking

SCIM_USER = {"externalId": "00uXYZ", "userName": "alice.chen@acme.example",
             "name": {"givenName": "Alice", "familyName": "Chen"},
             "emails": [{"value": "Alice.Chen@acme.example", "primary": True}]}


def test_upsert_stores_subject_label_and_pii(db):
    p = lifecycle.upsert_person_from_scim(db, SCIM_USER)
    assert p.idp_subject == "00uXYZ" and p.idp_issuer == settings.idp_issuer
    assert p.display_name == "Alice C."
    assert p.pii.email_hmac == email_hmac("alice.chen@acme.example")
    assert decrypt(p.pii.email_ciphertext) == "Alice.Chen@acme.example"
    assert decrypt(p.pii.name_ciphertext) == "Alice Chen"
    again = lifecycle.upsert_person_from_scim(db, {**SCIM_USER, "name": {"givenName": "Alicia", "familyName": "Chen"}})
    assert again.person_id == p.person_id and again.display_name == "Alicia C."


def test_upsert_falls_back_to_id(db):
    p = lifecycle.upsert_person_from_scim(db, {"id": "okta-1", "name": {"givenName": "Bo"}})
    assert p.idp_subject == "okta-1" and p.display_name == "Bo"


def _linked_person(db):
    p = lifecycle.upsert_person_from_scim(db, SCIM_USER)
    gh = linking.link_identity(db, person_id=p.person_id, provider="github", tenant="acme", external_id="1",
                               handle="a", method=LinkMethod.provider_asserted, actor="system:sync")
    sl = linking.link_identity(db, person_id=p.person_id, provider="slack", tenant="T0ACME", external_id="U1",
                               handle="a", method=LinkMethod.self_claim_oauth, actor="user:x")
    db.add(Suggestion(person_id=p.person_id, provider="github", tenant="acme", external_id="2", score=90,
                      reason="r"))
    db.flush()
    return p, gh, sl


def test_deprovision_cascade(db):
    p, gh, sl = _linked_person(db)
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="left")
    assert p.status == PersonStatus.deprovisioned
    assert gh.revoked_at is not None and sl.revoked_at is not None
    assert all(s.status == "dismissed" for s in db.scalars(select(Suggestion)))
    types = [e.type for e in db.scalars(select(OutboxEvent))]
    assert "person.deprovisioned" in types and types.count("identity.revoked") == 2
    actions = [e.action for e in db.scalars(select(LinkEvent).where(LinkEvent.person_id == p.person_id))]
    assert actions.count("revoked") == 2 and "person_deprovisioned" in actions
    # idempotent + cannot come back
    lifecycle.deprovision_person(db, p.person_id, actor="system:scim", reason="again")
    assert [e.type for e in db.scalars(select(OutboxEvent))].count("identity.revoked") == 2
    with pytest.raises(linking.LinkError):
        lifecycle.reactivate_person(db, p.person_id, actor="admin:x", reason="oops")


def test_deprovision_revokes_frozen_links(db):
    p, gh, _ = _linked_person(db)
    other = lifecycle.upsert_person_from_scim(db, {"externalId": "other", "name": {"givenName": "O"}})
    linking.link_identity(db, person_id=other.person_id, provider="github", tenant="acme", external_id="1",
                          handle="a", method=LinkMethod.self_claim_oauth, actor="user:o")
    assert gh.state == IdentityState.frozen
    lifecycle.deprovision_person(db, p.person_id, actor="admin:x", reason="left")
    assert gh.revoked_at is not None


def test_suspend_keeps_links_and_reactivate(db):
    p, gh, sl = _linked_person(db)
    lifecycle.suspend_person(db, p.person_id, actor="system:scim", reason="leave")
    assert p.status == PersonStatus.suspended and gh.revoked_at is None
    lifecycle.reactivate_person(db, p.person_id, actor="system:scim", reason="back")
    assert p.status == PersonStatus.active
