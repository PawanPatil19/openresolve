"""Provider sync: snapshot accounts, apply the A3 auto-link rules, create A0 suggestions.

A3 rules (the ONLY automatic links):
- Slack, only with ``OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1`` (Slack provisioned from the IdP, so members
  cannot edit their email): full member's profile email HMAC == person's PiiVault.email_hmac. With the
  setting off (the default), the same match is only an A0 suggestion for an admin to confirm, and a sync
  revokes Slack A3 links made earlier under that rule (each one gets an A0 suggestion to re-approve).
- GitHub: SAML external identity NameID == person's idp_subject.
- Google Workspace / Microsoft Entra: directory accounts are admin-managed, so the directory email
  (Google ``primaryEmail``; Entra ``mail`` of Members only) HMAC == person's email_hmac. When the
  person IdP *is* that directory (``settings.idp_issuer`` is the Google issuer, or the Entra issuer for
  that tenant), the account id also matches ``person.idp_subject`` directly (Google ``sub`` / Entra ``oid``).
Every rule must match exactly one active person (across rules too), otherwise no link.
Anything else is at most an A0 Suggestion for a human to confirm.

Safety: a provider whose listing fails (``ProviderError``, incl. ``ConfigError``) is aborted before any
write, so a partial or missing listing never marks accounts deleted or revokes links.
"""
import difflib
import logging
import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.crypto import email_hmac
from openresolve.models import (
    Conflict,
    Identity,
    LinkMethod,
    Person,
    PersonStatus,
    PiiVault,
    ProviderAccount,
    Suggestion,
    utcnow,
)
from openresolve.providers.base import Provider, ProviderAccountRecord, get_providers
from openresolve.providers.http import ProviderError
from openresolve.services.linking import active_link, link_identity, revoke_identity

ACTOR = "system:sync"
log = logging.getLogger(__name__)
GOOGLE_ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
DIRECTORY_PROVIDERS = {"google", "microsoft"}


def _issuer_is_directory(provider: str, tenant: str) -> bool:
    """True when the person IdP is this Google/Entra directory, so idp_subject == the account id."""
    iss = (settings.idp_issuer or "").rstrip("/")
    if provider == "google":
        return iss in GOOGLE_ISSUERS
    if provider == "microsoft":
        return iss.lower() in {f"https://login.microsoftonline.com/{tenant}/v2.0".lower(),
                               f"https://sts.windows.net/{tenant}".lower()}
    return False
SUGGEST_THRESHOLD = 0.8


def _norm(s: str | None) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9. ]", " ", (s or "").lower())).strip()


def _short_label(full: str) -> str:
    """'Dan Kowalski' -> 'dan k.' so it compares with the person's display label."""
    parts = _norm(full).split(" ")
    return f"{parts[0]} {parts[-1][0]}." if len(parts) >= 2 and parts[-1] else _norm(full)


def name_score(rec: ProviderAccountRecord, person_label: str) -> tuple[float, str]:
    """Best difflib ratio between the account's name/handle and a person's display label."""
    target = _norm(person_label)
    if not target:
        return 0.0, ""
    candidates = []
    if rec.display_name:
        candidates += [("display name", rec.display_name, _norm(rec.display_name)),
                       ("display name", rec.display_name, _short_label(rec.display_name))]
    if rec.handle:
        candidates.append(("handle", rec.handle, _norm(rec.handle.replace("-", " ").replace("_", " "))))
    best = (0.0, "")
    for kind, raw, cand in candidates:
        ratio = difflib.SequenceMatcher(None, cand, target).ratio()
        if ratio > best[0]:
            best = (ratio, f"{kind} '{raw}' resembles '{person_label}'")
    return best


def _upsert_account(db: Session, rec: ProviderAccountRecord) -> tuple[ProviderAccount, bool]:
    acct = db.scalars(select(ProviderAccount).where(
        ProviderAccount.provider == rec.provider, ProviderAccount.tenant == rec.tenant,
        ProviderAccount.external_id == rec.external_id)).first()
    created = acct is None
    if acct is None:
        acct = ProviderAccount(provider=rec.provider, tenant=rec.tenant, external_id=rec.external_id)
        db.add(acct)
    acct.handle = rec.handle
    acct.display_name = rec.display_name or None
    acct.email_hmac = email_hmac(rec.verified_email) if rec.verified_email else None  # never store plaintext
    acct.saml_name_id = rec.saml_name_id
    acct.is_bot = rec.is_bot
    acct.deleted = rec.deleted
    acct.last_seen_at = utcnow()
    return acct, created


def _a3_match(db: Session, rec: ProviderAccountRecord, trust_slack_emails: bool) -> Person | None:
    """Apply the provider-specific A3 rules; only active people qualify."""
    queries = []
    email_rule = DIRECTORY_PROVIDERS | ({"slack"} if trust_slack_emails else set())
    if rec.provider in email_rule and rec.verified_email:
        queries.append(select(Person).join(PiiVault).where(PiiVault.email_hmac == email_hmac(rec.verified_email)))
    if rec.provider == "github" and rec.saml_name_id:
        queries.append(select(Person).where(Person.idp_issuer == settings.idp_issuer,
                                            Person.idp_subject == rec.saml_name_id))
    if rec.provider in DIRECTORY_PROVIDERS and _issuer_is_directory(rec.provider, rec.tenant):
        queries.append(select(Person).where(Person.idp_issuer == settings.idp_issuer,
                                            Person.idp_subject == rec.external_id))
    matches: dict[str, Person] = {}
    for q in queries:
        rows = db.scalars(q.where(Person.status == PersonStatus.active).limit(2)).all()
        if len(rows) > 1:
            return None
        matches.update((p.person_id, p) for p in rows)
    # A3 must be unambiguous: two active people sharing a verified email (or rules pointing at
    # different people) is a data problem for a human, never a coin flip.
    return next(iter(matches.values())) if len(matches) == 1 else None


def _revoke_account_links(db: Session, acct: ProviderAccount, why: str) -> int:
    n = 0
    for ident in db.scalars(select(Identity).where(
            Identity.provider == acct.provider, Identity.tenant == acct.tenant,
            Identity.external_id == acct.external_id, Identity.revoked_at.is_(None))).all():
        revoke_identity(db, ident.identity_id, actor=ACTOR, reason=why)
        n += 1
    return n


def _add_suggestion(db: Session, rec: ProviderAccountRecord, person: Person, score: int, reason: str) -> bool:
    """Add one open A0 suggestion unless the person already has this provider or the pair was suggested
    before (never re-suggest a dismissed pair)."""
    has_provider_link = db.scalars(select(Identity.identity_id).where(
        Identity.person_id == person.person_id, Identity.provider == rec.provider,
        Identity.revoked_at.is_(None))).first()
    if has_provider_link:
        return False
    exists = db.scalars(select(Suggestion.id).where(
        Suggestion.person_id == person.person_id, Suggestion.provider == rec.provider,
        Suggestion.tenant == rec.tenant, Suggestion.external_id == rec.external_id)).first()
    if exists:
        return False
    db.add(Suggestion(person_id=person.person_id, provider=rec.provider, tenant=rec.tenant,
                      external_id=rec.external_id, score=score, reason=reason, status="open"))
    db.flush()
    return True


def _untrusted_email_suggestion(db: Session, rec: ProviderAccountRecord, trust_slack_emails: bool) -> int:
    """Slack email that is not trusted for A3: suggest the one active person with that email (A0)."""
    if rec.provider != "slack" or not rec.verified_email or trust_slack_emails:
        return 0
    rows = db.scalars(select(Person).join(PiiVault).where(
        PiiVault.email_hmac == email_hmac(rec.verified_email), Person.status == PersonStatus.active).limit(2)).all()
    if len(rows) != 1:
        return 0
    reason = ("A0: Slack profile email matches this person's email. Slack emails are not trusted for "
              "automatic links unless OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1.")
    return int(_add_suggestion(db, rec, rows[0], 100, reason))


SLACK_UNTRUSTED_REASON = "Slack email trust is off (OPENRESOLVE_SLACK_EMAILS_FROM_IDP)"


def _revoke_untrusted_slack_link(db: Session, rec: ProviderAccountRecord, current: Identity) -> tuple[bool, bool]:
    """With Slack email trust off, a Slack A3 link can only have come from the Slack email rule (the only
    A3 rule for Slack). Revoke it and leave an A0 suggestion for the same pair so an admin can re-approve.

    Returns (revoked, suggested).
    """
    if rec.provider != "slack" or current.link_method != LinkMethod.provider_asserted:
        return False, False
    person = current.person
    revoke_identity(db, current.identity_id, actor=ACTOR, reason=SLACK_UNTRUSTED_REASON)
    db.flush()
    if person.status != PersonStatus.active:
        return True, False
    return True, _add_suggestion(db, rec, person, 100,
                                 "A0: was an A3 link from the Slack profile email. Revoked because "
                                 f"{SLACK_UNTRUSTED_REASON}. Confirm to link it again.")


def _suggest(db: Session, rec: ProviderAccountRecord, people: list[Person], trust_slack_emails: bool) -> int:
    """Create A0 suggestions for an unmapped account (deduped; never re-suggest a dismissed pair)."""
    created = _untrusted_email_suggestion(db, rec, trust_slack_emails)
    for person in people:
        score, reason = name_score(rec, person.display_name or "")
        if score < SUGGEST_THRESHOLD:
            continue
        created += _add_suggestion(db, rec, person, int(round(score * 100)), f"A0 heuristic: {reason}")
    return created


def _open_conflicts(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(Conflict).where(Conflict.status == "open")) or 0


# A listing that succeeds but is suspiciously short (e.g. a delegated admin scoped to some org units)
# must not mass-revoke. Above this many disappearances, abort and let a human look.
MASS_REMOVAL_MIN = 5
MASS_REMOVAL_FRACTION = 0.2


def _check_mass_removal(db: Session, provider: Provider, records: list[ProviderAccountRecord]) -> None:
    """Raise ProviderError (before any write) if too many known accounts vanished in one run."""
    known = set(db.scalars(select(ProviderAccount.external_id).where(
        ProviderAccount.provider == provider.name, ProviderAccount.tenant == provider.tenant,
        ProviderAccount.deleted.is_(False))))
    if not known:
        return
    listed = {r.external_id for r in records if not r.deleted}
    vanished = len(known - listed)
    if vanished > max(MASS_REMOVAL_MIN, MASS_REMOVAL_FRACTION * len(known)):
        raise ProviderError(f"{provider.name}: {vanished} of {len(known)} known accounts missing from the "
                            f"listing; refusing to revoke in bulk. Check provider scope, then sync again.")


def sync_provider(db: Session, provider: Provider, *, trust_slack_emails: bool | None = None) -> dict:
    """Sync one provider tenant. Accounts that disappear from the listing are treated as deleted.

    ``trust_slack_emails`` defaults to ``settings.slack_emails_from_idp``.
    """
    if trust_slack_emails is None:
        trust_slack_emails = settings.slack_emails_from_idp
    stats = dict(seen=0, new_accounts=0, linked=0, conflicts=0, suggestions=0, deleted=0, revoked=0)
    # Fetch the complete listing BEFORE touching the DB. Live clients raise ProviderError rather than
    # return a partial list; letting it propagate here means nothing below (deletion sweep) runs.
    records = provider.list_accounts()
    _check_mass_removal(db, provider, records)
    people = list(db.scalars(select(Person).where(Person.status == PersonStatus.active)))
    seen_ids = set()
    conflicts_before = _open_conflicts(db)
    for rec in records:
        stats["seen"] += 1
        seen_ids.add(rec.external_id)
        acct, created = _upsert_account(db, rec)
        stats["new_accounts"] += created
        if rec.deleted:
            stats["deleted"] += 1
            stats["revoked"] += _revoke_account_links(db, acct, f"{rec.provider} account deleted")
            continue
        if rec.is_bot:
            continue
        current = active_link(db, rec.provider, rec.tenant, rec.external_id)
        # Only reached for accounts in a complete listing that passed the mass-removal check.
        if current is not None and not trust_slack_emails:
            revoked, suggested = _revoke_untrusted_slack_link(db, rec, current)
            if revoked:
                stats["revoked"] += 1
                stats["suggestions"] += suggested
                current = None
        match = _a3_match(db, rec, trust_slack_emails)
        if match is not None:
            before = current.assurance if current is not None and current.person_id == match.person_id else None
            result = link_identity(db, person_id=match.person_id, provider=rec.provider, tenant=rec.tenant,
                                   external_id=rec.external_id, handle=rec.handle,
                                   method=LinkMethod.provider_asserted, actor=ACTOR)
            if not isinstance(result, Conflict) and (current is None or before != result.assurance):
                stats["linked"] += 1
            continue
        if current is not None:
            current.last_seen_at = utcnow()
            if rec.handle:
                current.handle = rec.handle
            continue
        stats["suggestions"] += _suggest(db, rec, people, trust_slack_emails)

    gone = db.scalars(select(ProviderAccount).where(
        ProviderAccount.provider == provider.name, ProviderAccount.tenant == provider.tenant,
        ProviderAccount.deleted.is_(False), ProviderAccount.external_id.not_in(seen_ids))).all()
    for acct in gone:
        acct.deleted = True
        stats["deleted"] += 1
        stats["revoked"] += _revoke_account_links(db, acct, f"{acct.provider} account no longer listed")
    db.flush()
    stats["conflicts"] = _open_conflicts(db) - conflicts_before
    return stats


def run_sync(db: Session, provider_name: str | None = None, *, trust_slack_emails: bool | None = None) -> dict:
    """Sync all registered providers (or one). Caller commits.

    ``trust_slack_emails`` overrides ``settings.slack_emails_from_idp`` (``OPENRESOLVE_SLACK_EMAILS_FROM_IDP``)
    for this run; the demo seed passes True.

    A provider whose listing fails is reported as ``{"aborted": True, "error": ...}`` and leaves its
    accounts and links untouched.
    """
    providers = get_providers()
    names = [provider_name] if provider_name else list(providers)
    out = {}
    for name in names:
        if name not in providers:
            raise ValueError(f"unknown provider {name}")
        try:
            out[name] = sync_provider(db, providers[name], trust_slack_emails=trust_slack_emails)
        except ProviderError as e:
            # Abort this provider only: no accounts marked deleted, no links revoked. Others still sync.
            log.error("sync of %s aborted: %s", name, e)
            out[name] = {"aborted": True, "error": str(e)}
    return out
