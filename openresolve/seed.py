"""Load demo data: ``python -m openresolve.seed`` (resets tables) or ``python -m openresolve.seed --no-reset``.

Produces a realistic mix: A3 links from sync (GitHub SAML, Slack/Google/Microsoft directory email; the
seed trusts the demo Slack's emails as if OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1),
unmapped accounts (incl. a Workspace account with no person and an Entra guest), A0 suggestions, an A2 self-claim,
an A1 admin link, one open conflict, one deprovisioned person and some access-log rows.
"""
import argparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.db import Base, SessionLocal, engine, init_db
from openresolve.models import Identity, LinkMethod, Person
from openresolve.providers.base import mock_providers, set_providers
from openresolve.providers.fixtures import load_fixture
from openresolve.services import audit, lifecycle, linking, sync


def scim_payload(u: dict) -> dict:
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "externalId": u["externalId"],
            "userName": u["email"], "name": {"givenName": u["givenName"], "familyName": u["familyName"]},
            "emails": [{"value": u["email"], "primary": True}], "active": True}


def _person(db: Session, subject: str) -> Person:
    p = lifecycle.find_by_subject(db, subject)
    assert p is not None, subject
    return p


def _gh_identity(db: Session, external_id: str) -> Identity | None:
    return linking.active_link(db, "github", settings.github_tenant, external_id)


def seed(db: Session) -> dict:
    for u in load_fixture()["idp_users"]:
        lifecycle.upsert_person_from_scim(db, scim_payload(u))
    db.flush()

    # Always the fixture-backed mocks (GitHub, Slack, Google Workspace, Microsoft Entra), whatever
    # OPENRESOLVE_PROVIDER_MODE says: the demo must never call real APIs.
    # The demo Slack workspace stands for one provisioned from the IdP, so its emails are trusted for A3
    # (OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1). A real deployment decides this itself; the default is off.
    set_providers(mock_providers())
    trust_slack = settings.slack_emails_from_idp
    settings.slack_emails_from_idp = True
    try:
        stats = sync.run_sync(db)
    finally:
        settings.slack_emails_from_idp = trust_slack
        set_providers(None)

    gh = settings.github_tenant
    farid, hiro, erin = _person(db, "00u6farid"), _person(db, "00u8hiro"), _person(db, "00u5erin")
    # A2: Farid links his personal GitHub account through the (stubbed) OAuth flow.
    linking.link_identity(db, person_id=farid.person_id, provider="github", tenant=gh, external_id="1006",
                          handle="fhx", method=LinkMethod.self_claim_oauth, actor=f"user:{farid.person_id}")
    # A1: an admin links Hiro's personal account after a Slack call with him.
    linking.link_identity(db, person_id=hiro.person_id, provider="github", tenant=gh, external_id="1008",
                          handle="tanaka-h-personal", method=LinkMethod.admin_manual, actor="admin:console",
                          reason="Confirmed with Hiro on a video call (ticket IT-4821)")
    # Conflict: Erin claims Jamal's GitHub account (shared pairing laptop) -> Jamal's A3 link is frozen.
    linking.link_identity(db, person_id=erin.person_id, provider="github", tenant=gh, external_id="1010",
                          handle="jwright", method=LinkMethod.self_claim_oauth, actor=f"user:{erin.person_id}")
    # Offboarding: Ines leaves.
    ines = _person(db, "00u9ines")
    lifecycle.deprovision_person(db, ines.person_id, actor="system:scim", reason="Left the company")

    # Access log so "who resolved me" has data.
    alice, bob = _person(db, "00u1alice"), _person(db, "00u2bob")
    rows = [("ci-notifier", "ci-failure-notification", f"github:{gh}:1001", "hit", alice.person_id),
            ("ci-notifier", "ci-failure-notification", f"github:{gh}:1002", "hit", bob.person_id),
            ("ci-notifier", "ci-failure-notification", f"github:{gh}:1001", "hit", alice.person_id),
            ("cve-agent", "vuln-owner-lookup", f"github:{gh}:1001", "hit", alice.person_id),
            ("ci-notifier", "ci-failure-notification", f"github:{gh}:1004", "miss", None),
            ("cve-agent", "vuln-owner-lookup", f"github:{gh}:1006", "denied", None),
            ("ci-notifier", "ci-failure-notification", f"github:{gh}:1009", "miss", None)]
    for client_id, purpose, ref, result, pid in rows:
        audit.record_access(db, client_id=client_id, purpose=purpose, subject_ref=ref, result=result, person_id=pid)
    db.flush()
    return {"sync": stats, "people": len(db.scalars(select(Person)).all()),
            "unmapped_accounts": len(linking.unmapped_accounts(db))}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-reset", dest="reset", action="store_false", help="keep existing tables")
    args = parser.parse_args()
    if args.reset:
        Base.metadata.drop_all(engine)
    init_db()
    db = SessionLocal()
    try:
        if not args.reset and db.scalars(select(Person)).first() is not None:
            print("Database already seeded; use the default (reset) mode to reload.")
            return
        summary = seed(db)
        db.commit()
    finally:
        db.close()
    print(f"Seeded {summary['people']} people into {settings.database_url}; "
          f"unmapped accounts: {summary['unmapped_accounts']}")
    for name, s in summary["sync"].items():
        print(f"  sync {name}: {s}")


if __name__ == "__main__":
    main()
