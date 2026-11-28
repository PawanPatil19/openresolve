# Internal contracts (for parallel implementation)

Shared, already written (do not change signatures without telling the coordinator):
`openresolve/config.py`, `openresolve/db.py`, `openresolve/models.py`, `openresolve/crypto.py`, `openresolve/services/audit.py`, `openresolve/main.py`, `config/clients.yaml`.

Conventions
- SQLAlchemy 2.x ORM, sync sessions. Services take `db: Session` first and **do not commit**; API layer commits.
- Every link change: `audit.record_link_event(...)` + `audit.notify_person(...)` + (where listed) `audit.emit(...)`.
- Actors: `system:scim`, `system:sync`, `user:<person_id>`, `admin:<name>`.
- Subject refs are strings `provider:tenant:external_id` (e.g. `github:acme:12345`, `slack:T0ACME:U0XYZ`).
  The API also accepts the short form `provider:external_id` and fills the default tenant from settings.
- Never link on email/username alone except the explicit A3 rules below. A0 = Suggestion row only.
- Frozen (`IdentityState.frozen`), revoked (`revoked_at` set), or non-active person => not resolvable.

## openresolve/services/linking.py  (owner: lifecycle agent)
```python
class LinkError(Exception): ...            # bad input, e.g. missing justification
def link_identity(db, *, person_id, provider, tenant, external_id, handle, method: LinkMethod,
                  actor: str, reason: str | None = None) -> Identity | Conflict
    # assurance derived from method (provider_asserted=A3, self_claim_oauth=A2, admin_manual=A1)
    # admin_manual requires non-empty reason (raise LinkError)
    # same person already linked -> refresh verified_at/last_seen, maybe upgrade assurance, return it
    # other person holds active link -> freeze it, create Conflict, emit conflict event, return Conflict
    # emits identity.linked
def revoke_identity(db, identity_id, *, actor, reason) -> Identity     # emits identity.revoked
def resolve_conflict(db, conflict_id, *, decision: str, actor, reason) -> Conflict
    # decision in {"keep_existing", "award_claimant", "revoke_both"}; reason required
def accept_suggestion(db, suggestion_id, *, actor, reason) -> Identity | Conflict   # becomes A1 admin_manual
def dismiss_suggestion(db, suggestion_id, *, actor, reason=None) -> Suggestion
def unmapped_accounts(db, provider: str | None = None) -> list[ProviderAccount]
    # not deleted, not bot, no non-revoked Identity for (provider, tenant, external_id)
def unmapped_people(db, provider: str) -> list[Person]   # active people with no active link for provider
```

## openresolve/services/lifecycle.py  (owner: lifecycle agent)
```python
def upsert_person_from_scim(db, scim_user: dict, *, actor="system:scim") -> Person
def deprovision_person(db, person_id, *, actor, reason) -> Person
    # status=deprovisioned, revoke all identities, emit person.deprovisioned, open suggestions dismissed
def suspend_person / reactivate_person(db, person_id, *, actor, reason) -> Person
```

## openresolve/services/sync.py  (owner: lifecycle agent)
```python
def run_sync(db, provider_name: str | None = None) -> dict   # {"github": {...stats}, "slack": {...}}
    # pulls from openresolve/providers registry, updates ProviderAccount, applies A3 rules, creates A0 suggestions,
    # marks deleted accounts and revokes their links
```

## openresolve/services/resolver.py  (owner: resolve agent)
```python
def resolve(db, client: Client, *, from_ref: str, to_provider: str, purpose: str,
            min_assurance: str | None) -> ResolveResult | None   # None = uniform not-found
```

## HTTP surface
| Path | Owner | Auth |
|---|---|---|
| `POST /v1/resolve`, `POST /v1/resolve:batch` | resolve | client bearer token (clients.yaml) |
| `/scim/v2/Users` (POST, GET by id, PATCH, PUT, DELETE) | lifecycle | `Bearer settings.scim_token` |
| `/admin/api/*` JSON (people, identities, queues, link, revoke, conflicts, suggestions, sync, audit) | lifecycle | `Bearer settings.admin_token` |
| `GET /me/login`, `GET /me/callback`, `POST /me/logout` (+ `POST /me/dev-login` in dev only) person OIDC SSO | sso | none → sets signed person-session cookie (`openresolve_person`, path `/me`, 8 h, SameSite=Lax) |
| `GET /me` self-view; `POST /me/identities/{id}/remove` (own A2 links only) | sso | person session; POST needs per-session CSRF |
| `GET /me/link/{github,google,microsoft}/start`, `GET /me/link/{provider}/callback` A2 self-claim | sso | person session (person_id never a parameter) + signed single-use state bound to cookie |
| `/admin/*` HTML UI | ui | cookie session after entering admin token at `/admin/login` |
| `/healthz` | main | none |
