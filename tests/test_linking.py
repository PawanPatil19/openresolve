import pytest
from sqlalchemy import select

from openresolve.models import Conflict, Identity, IdentityState, LinkEvent, LinkMethod, OutboxEvent, PersonStatus
from openresolve.services import lifecycle, linking
from openresolve.services.linking import LinkError, link_identity


def make_person(db, subject, given="Test", family="User", email=None):
    return lifecycle.upsert_person_from_scim(db, {
        "externalId": subject, "name": {"givenName": given, "familyName": family},
        "emails": [{"value": email or f"{subject}@acme.example", "primary": True}]})


def gh(db, person, ext="42", method=LinkMethod.provider_asserted, reason=None, handle="octo"):
    return link_identity(db, person_id=person.person_id, provider="github", tenant="acme", external_id=ext,
                         handle=handle, method=method, actor="admin:test", reason=reason)


def events(db, type_):
    return db.scalars(select(OutboxEvent).where(OutboxEvent.type == type_)).all()


@pytest.mark.parametrize("method,level", [(LinkMethod.provider_asserted, "A3"),
                                          (LinkMethod.self_claim_oauth, "A2"),
                                          (LinkMethod.admin_manual, "A1")])
def test_assurance_from_method(db, method, level):
    p = make_person(db, "u1")
    ident = gh(db, p, method=method, reason="checked")
    assert ident.assurance.value == level and ident.link_method == method
    ev = events(db, "identity.linked")[0].payload
    assert ev["person_id"] == p.person_id and ev["provider"] == "github" and ev["tenant"] == "acme"
    assert ev["external_id"] == "42"
    assert events(db, "person.notify")


@pytest.mark.parametrize("reason", [None, "", "   "])
def test_admin_manual_requires_reason(db, reason):
    p = make_person(db, "u1")
    with pytest.raises(LinkError):
        gh(db, p, method=LinkMethod.admin_manual, reason=reason)
    assert db.scalars(select(Identity)).all() == []


def test_relink_same_person_upgrades_and_never_downgrades(db):
    p = make_person(db, "u1")
    first = gh(db, p, method=LinkMethod.admin_manual, reason="call")
    again = gh(db, p, method=LinkMethod.provider_asserted)
    assert again.identity_id == first.identity_id and again.assurance.value == "A3"
    third = gh(db, p, method=LinkMethod.self_claim_oauth)
    assert third.assurance.value == "A3"
    assert len(db.scalars(select(Identity)).all()) == 1


def test_cannot_link_inactive_person(db):
    p = make_person(db, "u1")
    lifecycle.suspend_person(db, p.person_id, actor="admin:t", reason="leave")
    with pytest.raises(LinkError):
        gh(db, p)


def _conflict(db):
    a, b = make_person(db, "a", "Ann", "A"), make_person(db, "b", "Ben", "B")
    existing = gh(db, a)
    conflict = gh(db, b, method=LinkMethod.self_claim_oauth, handle="octo2")
    return a, b, existing, conflict


def test_second_claim_freezes_and_creates_conflict(db):
    a, b, existing, conflict = _conflict(db)
    assert isinstance(conflict, Conflict)
    assert conflict.claimant_person_id == b.person_id and conflict.claimant_method == "self_claim_oauth"
    assert conflict.claimant_handle == "octo2" and conflict.status == "open"
    assert existing.state == IdentityState.frozen
    assert len(db.scalars(select(Identity)).all()) == 1  # claim NOT inserted
    assert db.scalars(select(LinkEvent).where(LinkEvent.action == "conflict_frozen")).first()
    assert events(db, "identity.conflict")
    # duplicate claim does not create a second conflict
    assert gh(db, b, method=LinkMethod.self_claim_oauth).id == conflict.id


def test_resolve_keep_existing(db):
    a, b, existing, conflict = _conflict(db)
    linking.resolve_conflict(db, conflict.id, decision="keep_existing", actor="admin:t", reason="verified")
    assert existing.state == IdentityState.active and existing.revoked_at is None
    assert conflict.status == "resolved" and conflict.resolution.startswith("keep_existing")


def test_resolve_award_claimant(db):
    a, b, existing, conflict = _conflict(db)
    linking.resolve_conflict(db, conflict.id, decision="award_claimant", actor="admin:t", reason="b owns it")
    assert existing.revoked_at is not None
    live = linking.active_link(db, "github", "acme", "42")
    assert live.person_id == b.person_id and live.assurance.value == "A2" and live.state == IdentityState.active
    assert events(db, "identity.revoked")


def test_resolve_revoke_both(db):
    a, b, existing, conflict = _conflict(db)
    linking.resolve_conflict(db, conflict.id, decision="revoke_both", actor="admin:t", reason="unclear")
    assert existing.revoked_at is not None
    assert linking.active_link(db, "github", "acme", "42") is None


def test_resolve_requires_valid_decision_and_reason(db):
    _, _, _, conflict = _conflict(db)
    with pytest.raises(LinkError):
        linking.resolve_conflict(db, conflict.id, decision="flip_coin", actor="admin:t", reason="x")
    with pytest.raises(LinkError):
        linking.resolve_conflict(db, conflict.id, decision="keep_existing", actor="admin:t", reason="")


def test_revoke_emits_and_allows_relink(db):
    a, b = make_person(db, "a"), make_person(db, "b")
    ident = gh(db, a)
    linking.revoke_identity(db, ident.identity_id, actor="admin:t", reason="wrong")
    ev = events(db, "identity.revoked")[0].payload
    assert ev["person_id"] == a.person_id and ev["external_id"] == "42"
    db.flush()
    new = gh(db, b)
    assert isinstance(new, Identity) and new.person_id == b.person_id


def test_unmapped_people(db):
    a, b = make_person(db, "a"), make_person(db, "b")
    gh(db, a)
    assert [p.person_id for p in linking.unmapped_people(db, "github")] == [b.person_id]
    assert {p.status for p in linking.unmapped_people(db, "slack")} == {PersonStatus.active}


def test_keep_existing_stays_frozen_while_another_conflict_is_open(db):
    a, b, existing, first = _conflict(db)
    c = make_person(db, "c", "Cat", "C")
    second = gh(db, c, method=LinkMethod.self_claim_oauth, handle="octo3")
    assert isinstance(second, Conflict) and second.id != first.id
    linking.resolve_conflict(db, first.id, decision="keep_existing", actor="admin:t", reason="b is wrong")
    assert existing.state == IdentityState.frozen  # c's claim is still undecided
    linking.resolve_conflict(db, second.id, decision="keep_existing", actor="admin:t", reason="c is wrong")
    assert existing.state == IdentityState.active


def test_concurrent_insert_race_becomes_conflict(db, monkeypatch):
    """Two writers both see 'no active link'; the loser hits uq_active_identity and gets a Conflict."""
    a, b = make_person(db, "a", "Ann", "A"), make_person(db, "b", "Ben", "B")
    winner = gh(db, a)
    real = linking.active_link
    calls = {"n": 0}

    def stale(*args, **kw):  # first lookup is the stale pre-insert read
        calls["n"] += 1
        return None if calls["n"] == 1 else real(*args, **kw)

    monkeypatch.setattr(linking, "active_link", stale)
    result = gh(db, b, method=LinkMethod.self_claim_oauth, handle="octo2")
    assert isinstance(result, Conflict) and result.claimant_person_id == b.person_id
    assert winner.state == IdentityState.frozen
    assert len(db.scalars(select(Identity)).all()) == 1
    db.commit()  # session still usable after the savepoint rollback
