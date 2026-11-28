# Internal contracts (for parallel implementation)

Shared, already written (do not change signatures without telling the coordinator):
`openresolve/config.py`, `openresolve/db.py`, `openresolve/models.py`, `openresolve/crypto.py`, `openresolve/services/audit.py`, `openresolve/main.py`, `openresolve/demo/clients.yaml`.

Conventions
- SQLAlchemy 2.x ORM, sync sessions. Services take `db: Session` first and **do not commit**; API layer commits.
- Every link change: `audit.record_link_event(...)` + `audit.notify_person(...)` + (where listed) `audit.emit(...)`.
- Actors: `system:scim`, `system:sync`, `user:<person_id>`, `admin:<verified email or IdP sub>` (console via SSO),
  `admin:token` (shared admin token: `/admin/api/*` bearer, or console token login in dev mode).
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
    # person.deprovisioned payload: {person_id, revoked_identity_ids, revoked_refs: ["provider:tenant:external_id", ...]}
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
| `GET /v1/events?after=&limit=` change feed (refs only, from `outbox_event`; never marks rows delivered) | resolve | client bearer token, and `events: true` in clients.yaml (else uniform 404) |
| `/scim/v2/Users` (POST, GET by id, PATCH, PUT, DELETE) | lifecycle | `Bearer settings.scim_token` |
| `/admin/api/*` JSON (people, identities, queues, link, revoke, conflicts, suggestions, sync, audit, sessions/revoke) | lifecycle | `Bearer settings.admin_token` (actor `admin:token`); a valid token always passes; failures counted per IP (over 10 / 5 min → 429) |
| `GET /me/login`, `GET /me/callback`, `POST /me/logout` (+ `POST /me/dev-login` in dev only) person OIDC SSO | sso | none → `web_session` row + signed session-id cookie (`openresolve_person`, path `/me`, 8 h, SameSite=Lax); logout revokes the row |
| `GET /me` self-view; `POST /me/identities/{id}/remove` (own A2 links only) | sso | person session; POST needs per-session CSRF |
| `GET /me/link/{github,google,microsoft}/start`, `GET /me/link/{provider}/callback` A2 self-claim | sso | person session (person_id never a parameter) + signed state bound to cookie, single-use via `used_flow` |
| `GET /admin/login`, `GET /admin/callback`, `POST /admin/logout` admin OIDC SSO | ui | none → `web_session` row + signed session-id cookie (`openresolve_admin`, path `/admin`, 8 h, SameSite=Strict); allowed if in `settings.admin_group` (claim `settings.admin_groups_claim`) or `settings.admins`; else 403, or 503 if neither is set. Multi-tenant issuer: group/email only for `tid` in `settings.admin_tenants`. Sessions carry a fingerprint of the SSO/admin settings and die when they change; logout revokes the row |
| `POST /admin/login` token paste | ui | `settings.admin_token`; only in dev mode or with `OPENRESOLVE_ADMIN_TOKEN_LOGIN=1` (else 404); a valid token always passes; failures share the per-IP limit |
| `/admin/*` HTML UI | ui | admin-session cookie; POST needs per-session CSRF |
| `/healthz` | main | none |

## Shared state (`openresolve/services/shared_state.py`, `openresolve/services/quotas.py`)
All of it is in the database, so replicas share it. These helpers commit themselves; call them before the
request does its own work.
```python
def consume_flow(db, kind, value, expires) -> bool     # INSERT sha256 into used_flow (primary key);
                                                       # True once, a duplicate key = replay. Starting a flow
                                                       # writes nothing: the value lives in a signed cookie
def create_session(db, kind, subject, ttl, data=None) -> str   # web_session row; returns the id for the signed cookie
def load_session(db, kind, sid) -> WebSession | None   # not expired, not revoked
def revoke_session(db, sid) -> None                    # logout
def revoke_sessions(db, kind, subject=None) -> int  # e.g. every admin session, or one admin actor
def record_login_failure(db, ip) -> int   # auth_failure row first, then count; returns Retry-After or 0
get_limiter().acquire(client_id, per_minute, cost=1) -> (ok, retry_after)
    # default DatabaseLimiter: sliding window over per-minute rows in quota_window (previous minute weighted
    # + current), insert-on-conflict + conditional increment; prunes old windows by its own clock
    # SlidingWindowLimiter (in memory) stays for tests: set_limiter(...)
```
Session kinds: `person` (subject = person_id) and `admin` (subject = audit actor; data has `kind` sso|token,
`name`, and `tfp` for token sessions).

Only `/v1/*` is in the public OpenAPI spec (`docs/openapi.json`, regenerated by `scripts/export_openapi.py`,
checked by `tests/test_openapi.py`). Every other router is mounted with `include_in_schema=False` in `main.py`.
