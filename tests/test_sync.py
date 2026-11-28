import pytest
from sqlalchemy import select

from openresolve.config import settings
from openresolve.models import (
    Identity,
    LinkEvent,
    LinkMethod,
    OutboxEvent,
    PersonStatus,
    ProviderAccount,
    Suggestion,
)
from openresolve.providers.base import ProviderAccountRecord, set_providers
from openresolve.providers.http import ProviderError
from openresolve.providers.mock_github import MockGitHubProvider
from openresolve.providers.mock_slack import MockSlackProvider
from openresolve.services import lifecycle, linking
from openresolve.services.sync import run_sync


class FakeProvider:
    def __init__(self, name, tenant, records):
        self.name, self.tenant, self.records = name, tenant, records

    def list_accounts(self):
        return list(self.records)


@pytest.fixture(autouse=True)
def reset_registry():
    yield
    set_providers(None)


@pytest.fixture(autouse=True)
def trust_slack_emails(monkeypatch):
    """Most tests here model a Slack provisioned from the IdP; tests of the default turn it off."""
    monkeypatch.setattr(settings, "slack_emails_from_idp", True)


def person(db, subject, given, family, email):
    return lifecycle.upsert_person_from_scim(db, {"externalId": subject,
                                                  "name": {"givenName": given, "familyName": family},
                                                  "emails": [{"value": email, "primary": True}]})


def gh(ext, handle, **kw):
    return ProviderAccountRecord(provider="github", tenant="acme", external_id=ext, handle=handle, **kw)


def sl(ext, handle, **kw):
    return ProviderAccountRecord(provider="slack", tenant="T0ACME", external_id=ext, handle=handle, **kw)


def links(db):
    return db.scalars(select(Identity).where(Identity.revoked_at.is_(None))).all()


def test_slack_email_a3_and_hmac_only(db):
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="ALICE@acme.example", display_name="Alice Chen"),
        sl("U2", "stranger", verified_email="nobody@else.example", display_name="Stranger")])})
    stats = run_sync(db)
    assert stats["slack"]["linked"] == 1
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.assurance.value == "A3"
    assert ident.link_method == LinkMethod.provider_asserted
    acct = db.scalars(select(ProviderAccount).where(ProviderAccount.external_id == "U1")).one()
    assert isinstance(acct.email_hmac, bytes) and b"alice" not in acct.email_hmac.lower()
    assert [a.external_id for a in linking.unmapped_accounts(db)] == ["U2"]


def test_slack_email_untrusted_by_default_is_a0_suggestion(db, monkeypatch):
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "zz-handle", verified_email="ALICE@acme.example", display_name="Somebody Else")])})
    stats = run_sync(db)
    assert links(db) == []
    assert (stats["slack"]["linked"], stats["slack"]["suggestions"]) == (0, 1)
    (s,) = db.scalars(select(Suggestion)).all()
    assert (s.person_id, s.external_id, s.status, s.score) == (alice.person_id, "U1", "open", 100)
    assert "OPENRESOLVE_SLACK_EMAILS_FROM_IDP" in s.reason
    run_sync(db)  # dedupe
    assert len(db.scalars(select(Suggestion)).all()) == 1


def test_slack_email_off_no_duplicate_with_name_suggestion(db, monkeypatch):
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="alice@acme.example", display_name="Alice Chen")])})
    run_sync(db)
    assert links(db) == []
    (s,) = db.scalars(select(Suggestion)).all()
    assert "Slack profile email" in s.reason


def test_slack_email_turned_off_revokes_earlier_a3_links(db, monkeypatch):
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    bob = person(db, "00u2", "Bob", "Li", "bob@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="alice@acme.example"),
        sl("U2", "bob", verified_email="bob@acme.example")])})
    run_sync(db)
    assert len(links(db)) == 2
    # An admin link on Slack is not based on the email rule and must stay.
    linking.revoke_identity(db, linking.active_link(db, "slack", "T0ACME", "U2").identity_id,
                            actor="test", reason="reset")
    linking.link_identity(db, person_id=bob.person_id, provider="slack", tenant="T0ACME", external_id="U2",
                          handle="bob", method=LinkMethod.admin_manual, actor="admin:console", reason="call")
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    stats = run_sync(db)
    assert (stats["slack"]["revoked"], stats["slack"]["suggestions"]) == (1, 1)
    (kept,) = links(db)
    assert kept.person_id == bob.person_id and kept.link_method == LinkMethod.admin_manual
    revoked = db.scalars(select(Identity).where(Identity.external_id == "U1")).one()
    assert revoked.revoked_at is not None
    ev = db.scalars(select(LinkEvent).where(LinkEvent.identity_id == revoked.identity_id,
                                            LinkEvent.action == "revoked")).one()
    assert "OPENRESOLVE_SLACK_EMAILS_FROM_IDP" in ev.reason
    assert db.scalars(select(OutboxEvent).where(OutboxEvent.type == "identity.revoked")).all()
    (s,) = db.scalars(select(Suggestion)).all()
    assert (s.person_id, s.external_id, s.status, s.score) == (alice.person_id, "U1", "open", 100)
    assert "re" in s.reason.lower() and "Revoked" in s.reason
    # Idempotent: nothing more happens on the next run.
    stats = run_sync(db)
    assert (stats["slack"]["revoked"], stats["slack"]["suggestions"]) == (0, 0)


def test_slack_untrusted_revoke_skipped_on_failed_listing(db, monkeypatch):
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="alice@acme.example")])})
    run_sync(db)

    class Broken:
        name, tenant = "slack", "T0ACME"

        def list_accounts(self):
            raise ProviderError("slack: boom")
    set_providers({"slack": Broken()})
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    assert run_sync(db)["slack"]["aborted"] is True
    assert len(links(db)) == 1


def test_trust_flag_parameter_overrides_setting(db, monkeypatch):
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="alice@acme.example")])})
    run_sync(db, trust_slack_emails=True)
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.assurance.value == "A3"


def test_env_bool(monkeypatch):
    from openresolve.config import Settings, env_bool
    name = "OPENRESOLVE_SLACK_EMAILS_FROM_IDP"
    monkeypatch.delenv(name, raising=False)
    assert Settings().slack_emails_from_idp is False
    for on in ("1", "true", "TRUE", "yes", "On", " on "):
        monkeypatch.setenv(name, on)
        assert Settings().slack_emails_from_idp is True
    for off in ("0", "false", "No", "OFF", ""):
        monkeypatch.setenv(name, off)
        assert Settings().slack_emails_from_idp is False
    monkeypatch.setenv(name, "ture")
    with pytest.raises(ValueError, match=name):
        Settings()
    monkeypatch.setenv("X_TEST_BOOL", "maybe")
    with pytest.raises(ValueError):
        env_bool("X_TEST_BOOL")
    assert env_bool("X_TEST_UNSET_BOOL", default=True) is True


def test_seed_trusts_demo_slack_without_touching_settings(db, monkeypatch):
    from openresolve.seed import seed
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    seen = []
    real = MockSlackProvider.list_accounts

    def spy(self):
        seen.append(settings.slack_emails_from_idp)
        return real(self)
    monkeypatch.setattr(MockSlackProvider, "list_accounts", spy)
    seed(db)
    assert seen == [False]  # the global setting is never flipped
    alice = linking.active_link(db, "slack", "T0ACME", "U0ALICE")
    assert alice is not None and alice.assurance.value == "A3"


def test_slack_email_setting_does_not_change_directory_rule(db, monkeypatch):
    monkeypatch.setattr(settings, "slack_emails_from_idp", False)
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"google": FakeProvider("google", "acme.com", [ProviderAccountRecord(
        provider="google", tenant="acme.com", external_id="g1", handle="alice@acme.example",
        verified_email="alice@acme.example")])})
    run_sync(db)
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.assurance.value == "A3"


def test_github_saml_a3(db):
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"github": FakeProvider("github", "acme", [
        gh("1", "alicec", saml_name_id="00u1"),
        gh("2", "someone", saml_name_id="00u-unknown")])})
    run_sync(db)
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.external_id == "1" and ident.assurance.value == "A3"


def test_no_auto_link_on_name_similarity_only_suggestion(db):
    dan = person(db, "00u4", "Dan", "Kowalski", "dan@acme.example")
    rec = gh("4", "dkowal-dev", display_name="Dan Kowalski", verified_email="4+dkowal-dev@users.noreply.github.com")
    set_providers({"github": FakeProvider("github", "acme", [rec, gh("5", "zzz", display_name="Quentin Q")])})
    stats = run_sync(db)
    assert links(db) == []
    (s,) = db.scalars(select(Suggestion)).all()
    assert s.person_id == dan.person_id and s.external_id == "4" and s.status == "open" and s.score >= 80
    assert "Dan" in s.reason and stats["github"]["suggestions"] == 1
    run_sync(db)  # dedupe
    assert len(db.scalars(select(Suggestion)).all()) == 1


def test_bots_and_inactive_people_never_linked(db):
    p = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    lifecycle.suspend_person(db, p.person_id, actor="admin:x", reason="leave")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [
        sl("U1", "alice", verified_email="alice@acme.example"),
        sl("B1", "bot", verified_email="alice@acme.example", is_bot=True)])})
    run_sync(db)
    assert links(db) == []
    assert [a.external_id for a in linking.unmapped_accounts(db)] == ["U1"]


def test_deleted_account_revokes_link(db):
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    prov = FakeProvider("slack", "T0ACME", [sl("U1", "alice", verified_email="alice@acme.example")])
    set_providers({"slack": prov})
    run_sync(db)
    assert len(links(db)) == 1
    prov.records = [sl("U1", "alice", verified_email="alice@acme.example", deleted=True)]
    stats = run_sync(db)
    assert links(db) == [] and stats["slack"]["revoked"] == 1
    ident = db.scalars(select(Identity)).one()
    assert ident.revoked_at is not None
    acct = db.scalars(select(ProviderAccount)).one()
    assert acct.deleted and linking.unmapped_accounts(db) == []


def test_account_missing_from_listing_is_deleted(db):
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    prov = FakeProvider("github", "acme", [gh("1", "alicec", saml_name_id="00u1")])
    set_providers({"github": prov})
    run_sync(db)
    prov.records = []
    run_sync(db)
    assert links(db) == []


def test_sync_a3_conflicts_with_other_persons_link(db):
    a = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    b = person(db, "00u2", "Bob", "Martinez", "bob@acme.example")
    linking.link_identity(db, person_id=b.person_id, provider="github", tenant="acme", external_id="1",
                          handle="alicec", method=LinkMethod.self_claim_oauth, actor="user:b")
    set_providers({"github": FakeProvider("github", "acme", [gh("1", "alicec", saml_name_id="00u1")])})
    stats = run_sync(db)
    assert stats["github"]["conflicts"] == 1
    assert run_sync(db)["github"]["conflicts"] == 0
    assert a.person_id != b.person_id


def test_mock_fixture_company(db):
    from openresolve.providers.fixtures import load_fixture
    for u in load_fixture()["idp_users"]:
        lifecycle.upsert_person_from_scim(db, {"externalId": u["externalId"],
                                               "name": {"givenName": u["givenName"], "familyName": u["familyName"]},
                                               "emails": [{"value": u["email"]}]})
    set_providers({"github": MockGitHubProvider(), "slack": MockSlackProvider()})
    stats = run_sync(db)
    assert stats["github"]["linked"] >= 8 and stats["slack"]["linked"] == 12
    assert stats["github"]["suggestions"] >= 1
    unmapped = {(a.provider, a.handle) for a in linking.unmapped_accounts(db)}
    assert ("github", "fhx") in unmapped and ("slack", "sam.agency") in unmapped
    assert ("github", "acme-ci-bot") not in unmapped and ("github", "old-contractor") not in unmapped
    assert all(p.status == PersonStatus.active for p in linking.unmapped_people(db, "github"))


def test_ambiguous_verified_email_is_not_auto_linked(db):
    person(db, "00u1", "Alice", "Chen", "shared@acme.example")
    person(db, "00u2", "Alicia", "Chen", "shared@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [sl("U1", "alice", verified_email="shared@acme.example")])})
    run_sync(db)
    assert links(db) == []


# ---------------------------------------------------------------- Google / Microsoft directory providers

GT, MT = "acme.example", "11111111-2222-3333-4444-555555555555"


def gg(ext, handle, **kw):
    return ProviderAccountRecord(provider="google", tenant=GT, external_id=ext, handle=handle, **kw)


def ms(ext, handle, **kw):
    return ProviderAccountRecord(provider="microsoft", tenant=MT, external_id=ext, handle=handle, **kw)


def test_google_and_microsoft_directory_email_a3(db):
    alice = person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"google": FakeProvider("google", GT, [gg("1084001", "alice@acme.example",
                                                              verified_email="Alice@acme.example")]),
                   "microsoft": FakeProvider("microsoft", MT, [
                       ms("obj-1", "alice@acme.example", verified_email="alice@acme.example"),
                       ms("obj-guest", "a#EXT#@acme.onmicrosoft.com", display_name="Zed Guest")])})
    stats = run_sync(db)
    assert stats["google"]["linked"] == 1 and stats["microsoft"]["linked"] == 1
    got = {(i.provider, i.external_id, i.assurance.value, i.link_method) for i in links(db)}
    assert got == {("google", "1084001", "A3", LinkMethod.provider_asserted),
                   ("microsoft", "obj-1", "A3", LinkMethod.provider_asserted)}
    assert all(i.person_id == alice.person_id for i in links(db))
    assert [a.external_id for a in linking.unmapped_accounts(db)] == ["obj-guest"]


@pytest.mark.parametrize("provider", ["google", "microsoft"])
def test_directory_ambiguous_email_is_not_linked(db, provider):
    person(db, "00u1", "Alice", "Chen", "shared@acme.example")
    person(db, "00u2", "Alicia", "Chen", "shared@acme.example")
    mk = gg if provider == "google" else ms
    set_providers({provider: FakeProvider(provider, GT if provider == "google" else MT,
                                          [mk("x1", "shared@acme.example", verified_email="shared@acme.example")])})
    run_sync(db)
    assert links(db) == []


def test_google_subject_rule_when_idp_is_google(db, monkeypatch):
    from openresolve.config import settings
    monkeypatch.setattr(settings, "idp_issuer", "https://accounts.google.com")
    alice = person(db, "108400000000000000001", "Alice", "Chen", "alice@acme.example")
    # Workspace account renamed / email differs from the SCIM email: the immutable sub still matches.
    set_providers({"google": FakeProvider("google", GT, [
        gg("108400000000000000001", "a.chen@acme.example", verified_email="a.chen@acme.example")])})
    run_sync(db)
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.assurance.value == "A3"


def test_microsoft_subject_rule_needs_matching_tenant_issuer(db, monkeypatch):
    from openresolve.config import settings
    monkeypatch.setattr(settings, "idp_issuer", f"https://login.microsoftonline.com/{MT}/v2.0")
    alice = person(db, "obj-1", "Alice", "Chen", "alice@acme.example")
    other = ProviderAccountRecord(provider="microsoft", tenant="other-tenant", external_id="obj-1",
                                  handle="alice@other.onmicrosoft.com")  # same oid string, other tenant
    set_providers({"microsoft": FakeProvider("microsoft", "other-tenant", [other])})
    run_sync(db)
    assert links(db) == []  # oid is only comparable within the issuer's own tenant
    set_providers({"microsoft": FakeProvider("microsoft", MT, [ms("obj-1", "alice@acme.onmicrosoft.com")])})
    run_sync(db)
    (ident,) = links(db)
    assert ident.person_id == alice.person_id and ident.external_id == "obj-1" and ident.tenant == MT


def test_directory_rules_pointing_at_different_people_do_not_link(db, monkeypatch):
    from openresolve.config import settings
    monkeypatch.setattr(settings, "idp_issuer", "https://accounts.google.com")
    person(db, "1084A", "Alice", "Chen", "alice@acme.example")
    person(db, "1084B", "Bob", "Martinez", "bob@acme.example")
    set_providers({"google": FakeProvider("google", GT, [gg("1084A", "bob@acme.example",
                                                              verified_email="bob@acme.example")])})
    run_sync(db)
    assert links(db) == []


class FailingProvider:
    def __init__(self, name, tenant, exc):
        self.name, self.tenant, self.exc = name, tenant, exc

    def list_accounts(self):
        raise self.exc


def test_failed_provider_listing_never_deletes_or_revokes(db):
    from openresolve.providers.http import ProviderError
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    set_providers({"slack": FakeProvider("slack", "T0ACME", [sl("U1", "alice", verified_email="alice@acme.example"),
                                                             sl("U2", "other")]),
                   "github": FakeProvider("github", "acme", [gh("1", "alicec", saml_name_id="00u1")])})
    run_sync(db)
    assert len(links(db)) == 2
    # Slack blows up (e.g. 5xx on page 3 of users.list); GitHub still syncs normally.
    set_providers({"slack": FailingProvider("slack", "T0ACME", ProviderError("slack: HTTP 500 on page 3")),
                   "github": FakeProvider("github", "acme", [gh("1", "alicec", saml_name_id="00u1")])})
    stats = run_sync(db)
    assert stats["slack"] == {"aborted": True, "error": "slack: HTTP 500 on page 3"}
    assert stats["github"]["seen"] == 1
    assert len(links(db)) == 2
    assert not any(a.deleted for a in db.scalars(select(ProviderAccount)).all())


def test_live_client_failing_mid_pagination_aborts_sync(db):
    import httpx

    from openresolve.providers.live_slack import SlackProvider
    person(db, "00u1", "Alice", "Chen", "alice@acme.example")
    page1 = {"ok": True, "members": [{"id": "U1", "name": "alice", "team_id": "T0ACME",
                                      "profile": {"email": "alice@acme.example"}}],
             "response_metadata": {"next_cursor": "c2"}}
    page2 = {"ok": True, "members": [{"id": "U2", "name": "bob", "team_id": "T0ACME", "profile": {}}],
             "response_metadata": {"next_cursor": ""}}
    fail = {"on": False}

    def handler(req):
        if "cursor=c2" in str(req.url):
            return httpx.Response(502) if fail["on"] else httpx.Response(200, json=page2)
        return httpx.Response(200, json=page1)
    prov = SlackProvider("T0ACME", "xoxb", client=httpx.Client(transport=httpx.MockTransport(handler)),
                         sleep=lambda s: None)
    set_providers({"slack": prov})
    run_sync(db)
    assert len(links(db)) == 1 and len(db.scalars(select(ProviderAccount)).all()) == 2
    fail["on"] = True  # page 2 now 502s (after retries): a partial listing must not delete U2
    stats = run_sync(db)
    assert stats["slack"]["aborted"] and "502" in stats["slack"]["error"]
    assert not any(a.deleted for a in db.scalars(select(ProviderAccount)).all()) and len(links(db)) == 1


def test_unconfigured_live_provider_reports_config_error(db):
    from openresolve.providers.base import UnconfiguredProvider
    set_providers({"google": UnconfiguredProvider("google", GT, ["OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN"])})
    stats = run_sync(db)
    assert stats["google"]["aborted"] and "OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN" in stats["google"]["error"]


def test_mock_directory_fixtures(db):
    from openresolve.providers.base import mock_providers
    from openresolve.providers.fixtures import load_fixture
    for u in load_fixture()["idp_users"]:
        lifecycle.upsert_person_from_scim(db, {"externalId": u["externalId"],
                                               "name": {"givenName": u["givenName"], "familyName": u["familyName"]},
                                               "emails": [{"value": u["email"]}]})
    set_providers(mock_providers(["google", "microsoft"]))
    stats = run_sync(db)
    assert stats["google"]["linked"] == 12 and stats["microsoft"]["linked"] == 11
    assert stats["microsoft"]["suggestions"] == 1  # Kofi: no mailbox -> A0 only
    unmapped = {(a.provider, a.handle) for a in linking.unmapped_accounts(db)}
    assert ("google", "temp.contractor@acme.example") in unmapped
    assert ("microsoft", "sam_partner-agency.example#EXT#@acmecorp.onmicrosoft.com") in unmapped
    assert ("microsoft", "kofi.mensah@acme.example") in unmapped



def test_short_listing_does_not_mass_revoke(db):
    """A successful but suspiciously short listing aborts instead of revoking most links."""
    for i in range(10):
        person(db, f"00u{i}", f"P{i}", "X", f"p{i}@acme.example")
    full = [sl(f"U{i}", f"p{i}", verified_email=f"p{i}@acme.example") for i in range(10)]
    prov = FakeProvider("slack", "T0ACME", full)
    set_providers({"slack": prov})
    run_sync(db)
    assert len(links(db)) == 10
    prov.records = full[:2]  # 8 of 10 vanish: above the safety threshold
    stats = run_sync(db)
    assert stats["slack"]["aborted"] and "refusing" in stats["slack"]["error"]
    assert len(links(db)) == 10
    assert not any(a.deleted for a in db.scalars(select(ProviderAccount)))
