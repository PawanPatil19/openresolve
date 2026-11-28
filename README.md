# OpenResolve

[![CI](https://github.com/PawanPatil19/openresolve/actions/workflows/ci.yml/badge.svg)](https://github.com/PawanPatil19/openresolve/actions/workflows/ci.yml)

**A standard identity resolution API and SDK.** OpenResolve answers one question, safely, for any code that
needs it: *"who is this person in that tool?"*

CI fails for GitHub user `1001`: which Slack user gets the DM? A ticket comes in from a Microsoft account:
whose GitHub handle goes on the PR review? Instead of a hand-kept `users.yaml` or matching on email,
you make one call:

```python
client.resolve("github:1001", to="slack")   # -> slack:T0ACME:U0ALICE, assurance A3
```

(`github:1001` is Alice in the demo company that `python -m openresolve.seed` creates.)

> **Alpha.** OpenResolve is early software (`0.1.0a1`) and not production-ready yet. See
> [Status and known gaps](#status-and-known-gaps), the [threat model](docs/threat-model.md),
> [SECURITY.md](SECURITY.md) and the [CHANGELOG](CHANGELOG.md).

Answers come from people sourced from your IdP (SCIM) and linked to their GitHub, Slack, Google and
Microsoft accounts on **immutable ids**. Every link carries an **assurance level**, and every call is
**purpose-scoped, quota-limited and audited**. Offboarding someone in the IdP revokes all their links,
and a change feed tells your code to drop cached answers.

It fits anywhere a script or service needs to route to a person: CI and deploy notifications, chatops and
on-call bots, internal tools, sync jobs, one-off scripts.

<a href="https://openresolve.vercel.app/#intro"><img src="docs/intro.gif" width="720" alt="Animated preview: a person from the IdP linked to GitHub, Slack, Google and Microsoft accounts, each link with an assurance level"></a>

**[Watch the intro video](https://openresolve.vercel.app/#intro)** (under a minute, with music; [MP4](website/assets/intro.mp4)).
The video is generated from code in [`video/`](video/README.md).

See [docs/api.md](docs/api.md) for the REST reference, [docs/python-sdk.md](docs/python-sdk.md) for the
Python SDK, [PRODUCT.md](PRODUCT.md) for the product analysis and positioning, and
[CONTRACTS.md](CONTRACTS.md) for the module boundaries.

## Use it

**From Python** (the SDK depends only on `httpx`):

```bash
# Not on PyPI yet. Until the first release, install the client from Git:
pip install "openresolve @ git+https://github.com/PawanPatil19/openresolve"
```

```python
from openresolve import Client

client = Client("https://openresolve.example.com", token="...", purpose="ci-failure-notification")
person = client.resolve("github:12345", to="slack")   # Resolution, or None when there is no answer
if person:
    print(person.external_id, person.handle, person.assurance)
```

**From GitHub Actions**, with the action in this repo. The job signs in with its GitHub OIDC token, so
there is no OpenResolve secret to store:

```yaml
permissions:
  id-token: write
steps:
  - id: who
    uses: PawanPatil19/openresolve@main   # pin a tag or commit sha
    with:
      url: https://openresolve.example.com
      to: slack
      purpose: ci-failure-notification
  # then use ${{ steps.who.outputs.found }} and ${{ steps.who.outputs.external-id }}
```

See [docs/github-action.md](docs/github-action.md) for the inputs, the server's `oidc` client block, and a
full example that DMs the commit author on Slack.

**Over HTTP**, from any language:

```bash
curl -s https://openresolve.example.com/v1/resolve \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"from":"github:12345","to":"slack","purpose":"ci-failure-notification"}'
# {"ref":"slack:T0ACME:U0ALICE","handle":"alice","email":null,"assurance":"A3","fresh_until":"..."}
```

| Endpoint | What it does |
|---|---|
| `POST /v1/resolve` | One subject to the same person in another provider |
| `POST /v1/resolve:batch` | Up to 50 subjects in one call |
| `GET /v1/events` | Feed of link changes (`identity.linked`, `identity.revoked`, `person.deprovisioned`) for cache invalidation |

Refs are `provider:tenant:external_id` (`github:acme:12345`) or the short form `provider:external_id`.
The public OpenAPI spec is committed at [docs/openapi.json](docs/openapi.json); regenerate it with
`python scripts/export_openapi.py`.

## Run the server (SQLite, about 1 minute)

```bash
pip install "openresolve[server] @ git+https://github.com/PawanPatil19/openresolve"
#   (from a checkout instead: pip install -e ".[server,dev]")
python -m openresolve.seed                 # demo company in ./openresolve.db: 12 people, mock providers
OPENRESOLVE_DEV_MODE=1 uvicorn openresolve.main:app --port 8000   # dev mode: demo secrets and tokens
```

With no settings the server uses the bundled demo client registry (`openresolve/demo/clients.yaml`) and a
SQLite file in the current directory. Point `OPENRESOLVE_CLIENTS_FILE` and `OPENRESOLVE_DATABASE_URL` at your
own for anything real. Without `OPENRESOLVE_DEV_MODE=1` the server refuses to start while it would use
the public dev secrets, the demo registry, or any plain-text `dev_token`.

- Admin console: http://localhost:8000/admin (token: `dev-admin-token`; token sign-in works in dev mode only,
  production uses [Admin SSO](#admin-sso))
- Public API docs: http://localhost:8000/docs (only `/v1`; SCIM, admin and `/me` routes are internal and
  left out of the spec)

Resolve someone the way the example CI notifier does:

```bash
curl -s localhost:8000/v1/resolve \
  -H 'Authorization: Bearer dev-ci-notifier-token' -H 'Content-Type: application/json' \
  -d '{"from":"github:1001","to":"slack","purpose":"ci-failure-notification"}'
# {"ref":"slack:T0ACME:U0ALICE","handle":"alice","email":null,"assurance":"A3","fresh_until":"..."}

python examples/ci_notifier.py --actor-id 1001 --repo acme/api --run-id 42   # dry-run DM (needs a checkout)
```

To use Postgres instead, run `docker compose up`.

Tests: `python -m pytest -q`

## How it works

| Piece | Where |
|---|---|
| IdP lifecycle (SCIM 2.0 `/scim/v2/Users`) | `openresolve/api/scim.py`, `openresolve/services/lifecycle.py` |
| Provider sync (mock GitHub + Slack; real clients plug into the same protocol) | `openresolve/providers/`, `openresolve/services/sync.py` |
| Linking: A3 provider-asserted, A2 self-claim OAuth, A1 admin + justification, A0 suggestions only | `openresolve/services/linking.py`, `openresolve/api/selfservice.py` |
| Conflicts: a second claim on an account freezes the link and goes to a queue | `openresolve/services/linking.py` |
| Resolve API `/v1/resolve`, `/v1/resolve:batch` | `openresolve/api/resolve.py`, `openresolve/services/resolver.py` |
| Change feed `/v1/events` (read-only view of the outbox) | `openresolve/api/events.py` |
| Python SDK (`from openresolve import Client`) | `openresolve/client/` |
| Client scopes, purposes, min assurance, events access, quotas | `openresolve/demo/clients.yaml` (demo; set `OPENRESOLVE_CLIENTS_FILE` for your own), `openresolve/services/policy.py`, `openresolve/services/quotas.py` |
| Client auth: workload OIDC tokens (GitHub Actions) or hashed static tokens | `openresolve/auth/workload.py`, `openresolve/services/policy.py` |
| GitHub Action `OpenResolve resolve` | `action.yml`, `scripts/action_resolve.sh`, [docs/github-action.md](docs/github-action.md) |
| Audit: `link_event`, `access_log`, outbox events, person notifications | `openresolve/services/audit.py` |
| Admin console: people, identities, unmapped/conflict queues, audit | `openresolve/ui/` |

### Security properties

- Not-found and not-permitted return the same `404 {"detail":"not_found"}`, so clients can't enumerate the directory.
- The events feed carries account refs only: no person ids, names or emails.
- Resolve answers never put an email in `handle`: a handle that contains `@` (as for most Google and
  Microsoft accounts) is `null`. Only a client with `email: true` in the clients file gets an address, in
  a separate `email` field, and only the directory-verified one (Google primary email, Entra mailbox of a
  member, never a guest). GitHub logins and Slack usernames are returned as before.
- A request may raise the client's assurance floor but never lower it.
- Frozen, revoked, suspended and deprovisioned records are never resolvable.
- Emails are stored only as a keyed HMAC (for matching) and encrypted ciphertext.
- Deprovisioning revokes every link, emits `person.deprovisioned`, and dismisses open suggestions.
  A client may still use a cached answer until its `fresh_until` (up to 15 minutes) unless it polls
  `/v1/events`.

The [threat model](docs/threat-model.md) covers the main threats and open gaps. Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).

## Providers

Sync pulls accounts from each enabled provider (`OPENRESOLVE_PROVIDERS`, default `github,slack,google,microsoft`). `OPENRESOLVE_PROVIDER_MODE=mock` (the default) serves the fixtures in `openresolve/providers/fixtures.json`. `OPENRESOLVE_PROVIDER_MODE=live` calls the real APIs. You can switch one provider at a time with `OPENRESOLVE_PROVIDER_MODE_<NAME>`, for example `OPENRESOLVE_PROVIDER_MODE_SLACK=live`. If a live provider is missing a credential, its sync is aborted with a `ConfigError` that names the env var, and the other providers still sync. If a live listing fails part-way (HTTP error, `ok:false`, GraphQL `errors`, 429 retries used up), that provider's sync is aborted before anything is written. A partial listing never marks accounts deleted or revokes links.

| Provider | Env vars | Account id (`external_id`) | Required scopes / permissions |
|---|---|---|---|
| GitHub (`live_github.py`, GraphQL v4) | `OPENRESOLVE_GITHUB_ORG`, `OPENRESOLVE_GITHUB_TOKEN`, `OPENRESOLVE_GITHUB_API_URL` (GHES: `https://host/api/v3`, GraphQL goes to `https://host/api/graphql`) | `databaseId` (never the login or email) | Token with `read:org`, plus `admin:org` to read SAML external identities. Or a GitHub App installation token with Members: read |
| Slack (`live_slack.py`, `users.list`) | `OPENRESOLVE_SLACK_TEAM`, `OPENRESOLVE_SLACK_BOT_TOKEN`, `OPENRESOLVE_SLACK_API_URL`, `OPENRESOLVE_SLACK_EMAILS_FROM_IDP` (default off) | user `id` | Bot scopes `users:read`, `users:read.email` |
| Google Workspace (`live_google.py`, Admin SDK Directory) | `OPENRESOLVE_GOOGLE_TENANT` (primary domain), `OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN` | user `id` (= OIDC `sub`) | `https://www.googleapis.com/auth/admin.directory.user.readonly`, through a service account with domain-wide delegation that impersonates an admin |
| Microsoft Entra ID (`live_microsoft.py`, Graph `/users`) | `OPENRESOLVE_MICROSOFT_TENANT` (tenant id), `OPENRESOLVE_MICROSOFT_CLIENT_ID`, `OPENRESOLVE_MICROSOFT_CLIENT_SECRET`, `OPENRESOLVE_GRAPH_API_URL` | object `id` (= OIDC `oid`) | `User.Read.All` **application** permission with admin consent (client-credentials flow) |

A3 rules for these providers:

- **Slack:** people can edit their own Slack email unless Slack is provisioned from the IdP (SAML SSO and SCIM). OpenResolve cannot check that, so you have to say so. Set `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1` to trust Slack profile emails for A3 links. It is off by default. While it is off, a Slack email that matches a person becomes an A0 suggestion in the unmapped queue for an admin to confirm. A sync with the setting off also revokes Slack A3 links made earlier under the email rule, and leaves an A0 suggestion for each one so an admin can re-approve it. **If your Slack is provisioned from the IdP, set the setting before you upgrade**, or those links are revoked on the next sync. A failed or suspiciously short listing still aborts before anything is revoked. Either way only full members of the team count. Guests, Slack Connect users and users from other teams are synced with no email. The demo seed and `docker compose` turn the setting on, because the demo Slack stands for an IdP-provisioned workspace.
- **Google and Microsoft:** the directory email (Google `primaryEmail`; Entra `mail`, members only, never guests) must match exactly one active person. If `OPENRESOLVE_IDP_ISSUER` is the Google issuer, or the Entra issuer for that tenant, the account id is also matched against the person's IdP subject. For Entra, that subject must be the `oid`.
- **Suspended or blocked accounts:** a suspended Workspace account or a disabled Entra account is still the same person's account, so its link is kept. Only an account that has disappeared from the listing is treated as deleted.

## Person SSO and self-service linking

People sign in at `/me` with your IdP (OIDC authorization code + PKCE + nonce). `/me` shows their linked accounts,
link history and which tools resolved them, and lets them link GitHub, Google (Workspace or personal Gmail) and
Microsoft (Entra work accounts or personal Outlook / M365) as **A2** self-claims, or remove their own A2 links.
Accounts are keyed on immutable ids (GitHub `id`, Google `sub`, Microsoft `oid`), never on email.

Set `OPENRESOLVE_BASE_URL` to the public URL of this service (e.g. `https://openresolve.example.com`) and leave `OPENRESOLVE_DEV_MODE` unset (dev mode is off by default).
Register these redirect URIs with each provider:

| Flow | Redirect URI |
|---|---|
| Person sign-in (your IdP) | `{OPENRESOLVE_BASE_URL}/me/callback` |
| Link GitHub / Google / Microsoft | `{OPENRESOLVE_BASE_URL}/me/link/github/callback`, `.../me/link/google/callback`, `.../me/link/microsoft/callback` |

**Sign-in IdP (Okta or any OIDC provider).** Create an OIDC web app (authorization code, PKCE) and set
`OPENRESOLVE_OIDC_ISSUER` (e.g. `https://acme.okta.com` or `https://acme.okta.com/oauth2/default`),
`OPENRESOLVE_OIDC_CLIENT_ID`, `OPENRESOLVE_OIDC_CLIENT_SECRET`, optionally `OPENRESOLVE_OIDC_SCOPES` (default `openid email profile`).
`OPENRESOLVE_OIDC_SUBJECT_CLAIM` (default `sub`) names the ID-token claim that equals the SCIM `externalId` stored as
`person.idp_subject`; `OPENRESOLVE_IDP_ISSUER` must match the issuer your SCIM people were created under. Only `active`
people can sign in. Entra ID or Google Workspace work too as the sign-in IdP: use
`https://login.microsoftonline.com/<tenant-id>/v2.0` or `https://accounts.google.com` as the issuer. A multi-tenant
Entra issuer (`/common`, `/organizations`) is refused for sign-in unless `OPENRESOLVE_OIDC_ALLOWED_TENANTS` lists the
tenant ids (`tid`) that may sign in.

**GitHub.** Create a GitHub OAuth app (scope `read:user` is requested) and set `OPENRESOLVE_GITHUB_OAUTH_CLIENT_ID`,
`OPENRESOLVE_GITHUB_OAUTH_CLIENT_SECRET`. Links use tenant `OPENRESOLVE_GITHUB_ORG`.

**Google (Workspace and personal Gmail).** In Google Cloud, create an OAuth client of type *Web application*
(external user type if personal Gmail accounts must link) and set `OPENRESOLVE_GOOGLE_OAUTH_CLIENT_ID`,
`OPENRESOLVE_GOOGLE_OAUTH_CLIENT_SECRET`. The email must be verified. Tenant is the Workspace domain (`hd`), or `consumer`.

**Microsoft (Entra ID and personal Outlook / M365).** Register an app in Entra ID with *Accounts in any
organizational directory and personal Microsoft accounts* (it signs in via the `common` endpoint) and a Web redirect
URI, then set `OPENRESOLVE_MICROSOFT_CLIENT_ID`, `OPENRESOLVE_MICROSOFT_CLIENT_SECRET`. The issuer is checked against the token's
`tid`; tenant is `tid` (personal accounts: `9188040d-6c67-4c5b-b112-36a304b66dad`).

**Local dev.** With `OPENRESOLVE_DEV_MODE=1` and no `OPENRESOLVE_OIDC_ISSUER`, `/me/login` is a labelled DEV page to pick any
active person, and a provider without a client id shows a labelled stub page to type the account id. With
dev mode off, or once `OPENRESOLVE_OIDC_ISSUER` is set, missing settings return `503` instead.

The link `state` is signed, expires after 10 minutes, is bound to the session person and to an HttpOnly cookie
(which also holds the PKCE verifier and nonce), and is single-use on every replica (`used_flow` table). Sessions are server-side rows; logout revokes them.

## Admin SSO

The admin console at `/admin` signs in with the same OIDC IdP as person SSO (`OPENRESOLVE_OIDC_ISSUER`,
`OPENRESOLVE_OIDC_CLIENT_ID`, `OPENRESOLVE_OIDC_CLIENT_SECRET`). It has its own flow cookie, state, nonce and PKCE
verifier, and its own session cookie (`openresolve_admin`, path `/admin`). Register a second redirect URI:

| Flow | Redirect URI |
|---|---|
| Admin sign-in (your IdP) | `{OPENRESOLVE_BASE_URL}/admin/callback` |

Say who is an admin with one or both of:

- `OPENRESOLVE_ADMIN_GROUP`: a group name. It must appear in the ID-token claim named by
  `OPENRESOLVE_ADMIN_GROUPS_CLAIM` (default `groups`). In Okta, add a groups claim to the ID token. In Entra,
  group claims are object ids unless you configure names.
- `OPENRESOLVE_ADMINS`: a comma-separated allowlist. An entry with `@` matches the `email` claim only when
  `email_verified` is true (boolean or the string `"true"`). Any other entry matches the IdP `sub` claim.

With neither set, admin sign-in returns `503`. Someone who signs in but matches neither gets `403`.

With a multi-tenant Entra issuer (`/common`, `/organizations`), anyone can create a group with the same name, or
an account with any email, in their own tenant. So group and email matches count only when the token's `tid` is
in `OPENRESOLVE_ADMIN_TENANTS` (comma-separated tenant ids). Without it, only `sub` entries work. A
tenant-specific issuer does not need this.

Changing any SSO or admin-access setting (issuer, client id, group, groups claim, allowlist, admin tenants) ends
every SSO admin session. So does turning SSO off. Remove someone from the allowlist, restart, and their session
stops working.

Each admin's actions are written to `link_event` as `admin:<verified email>`, or `admin:<sub>` when the token has
no verified email. The console shows the signed-in admin's name.

The shared `OPENRESOLVE_ADMIN_TOKEN` (at least 32 characters outside dev mode, like the SCIM token) stays as a break-glass and automation path. It works as a bearer token for
`/admin/api/*`, and those calls are audited as `admin:token`. The API does not accept the console cookie. Pasting
the token into the console works only in dev mode, or with `OPENRESOLVE_ADMIN_TOKEN_LOGIN=1`. Rotating the token
ends every token session. SSO sessions are not affected.

Failed token attempts (console paste or API bearer) are counted per client IP. After 10 failures in 5 minutes,
further wrong tokens get `429` with `Retry-After`. A valid token always gets through, so nobody can lock out the
break-glass path by failing on purpose. Each failure is stored in the `auth_failure` table before the server
decides, so the limit holds across replicas and under parallel bursts. Behind a proxy, run uvicorn with
`--proxy-headers` so it sees the real client IP.

## Stubbed in this MVP

| Stub | Production path |
|---|---|
| Mock providers loaded from `openresolve/providers/fixtures.json` (the default, `OPENRESOLVE_PROVIDER_MODE=mock`) | Live clients for GitHub, Slack, Google Workspace and Microsoft Entra are built in (see [Providers](#providers)). Still missing: minting the Google token from a service account inside the service, and webhook/event-driven sync instead of polling |
| Dev login page and stub link pages when SSO / OAuth clients are unset (`OPENRESOLVE_DEV_MODE=1` only) | Real OIDC SSO + GitHub / Google / Microsoft OAuth, see [Person SSO and self-service linking](#person-sso-and-self-service-linking) |
| Fernet with a dev key | KMS envelope encryption |
| Outbox table, served as a poll feed (`GET /v1/events`) | Push to webhooks or Pub/Sub |
| YAML policy | OPA/Cedar |

## Status and known gaps

OpenResolve is **alpha** software (`0.1.0a1`), an early MVP. It is not production-ready yet. Changes are
listed in [CHANGELOG.md](CHANGELOG.md). Known gaps:

**Security / deployment**
- Resolve clients authenticate with a workload OIDC token or a static bearer token. GitHub Actions OIDC is
  built: a client's `oidc` block lists the issuer, audience and claims to match (see
  [docs/github-action.md](docs/github-action.md)). For GitHub, the block must name the org's exact numeric
  `repository_owner_id` (`gh api orgs/<org> --jq .id`), because logins can be renamed and taken. Use an
  audience unique to the server, such as its URL. Other issuers, such as GKE, use the same block if they
  publish discovery and JWKS. The tests use a fake issuer, not GitHub itself. Static tokens are stored as SHA-256 hashes
  (`python -m openresolve.tokens` makes one), and you can list two hashes to rotate.
- Dev mode is off by default. Unless `OPENRESOLVE_DEV_MODE=1`, the app refuses to start while any secret still has
  its public dev default, while the clients file is the bundled demo, or while any client has a plain `dev_token`.
- Shared state lives in the database, so you can run more than one replica against one Postgres. Used login
  and link states (`used_flow`), sessions (`web_session`), quota counters (`quota_window`) and failed admin
  logins (`auth_failure`) are all tables. Opening a login page writes nothing; only the callback does. Logout revokes the session row. Rotating the admin token ends token
  sessions. Expired rows are pruned on write, at most every 5 minutes per process. What is still per process: the
  OIDC discovery and JWKS caches (refetched after an hour or on an unknown key), and the client registry file.
- Quotas use a sliding-window estimate over per-minute counters, so a burst across a minute boundary cannot
  double the limit. It is an estimate: it assumes calls were spread evenly over the previous minute. Each quota
  check is one extra database transaction.
- New tables are created by `init_db` on startup (`create_all`). There are no migrations yet, so a schema change to
  an existing table needs a manual step.
- Sync runs are not coordinated across replicas. Start one sync at a time.
- Admins sign in with SSO (see [Admin SSO](#admin-sso)). Group membership in the IdP is checked only at sign-in:
  OpenResolve cannot ask the IdP later. Someone removed from the group in the IdP keeps access until their
  8-hour session ends. Changing the allowlist or admin settings here ends sessions at once. To cut one admin off
  without a restart, call `POST /admin/api/sessions/revoke` with `{"actor": "admin:kim@acme.example"}` (or `{}`
  for every admin session). There is no dual approval for manual links.
- The failed-token limit does not stop guessing by itself, because a valid token always works. It slows and
  flags noisy attempts. Use a long random admin token (for example `python -c "import secrets;
  print(secrets.token_urlsafe(32))"`).
- PII encryption uses a local Fernet key. KMS envelope encryption is not wired.
- 401 and 422 requests (resolve and events) are not written to `access_log`.

**Data correctness**
- Slack emails give A3 links only when you set `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1`. OpenResolve cannot verify that Slack really is provisioned from your IdP; that is your call.
- Sync refuses to revoke when more than 20% of known accounts vanish in one run. A smaller but still wrong listing (e.g. a scoped delegated admin) can still revoke links.
- GitHub Enterprise Server: sync works, but the self-service link flow still sends people to github.com.

**API**
- `GET /v1/events` is poll-only and reads the outbox table directly. There is no retention or pruning of old events yet, and event ids are increasing but not contiguous.
- The public API is `v1` but still pre-1.0: fields may be added. Admin, SCIM and `/me` routes are internal and are not in the public spec.

**Not built yet**
- Push delivery of events (webhooks or Pub/Sub), SDKs for languages other than Python, Jira / PagerDuty / GitLab providers, a Backstage plugin, OPA/Cedar policy, multi-tenant hosting.

See [PRODUCT.md](PRODUCT.md) for the product reasoning.

## Security

See [SECURITY.md](SECURITY.md) for supported versions and how to report a vulnerability privately, and
[docs/threat-model.md](docs/threat-model.md) for the threat model.

## License

Apache-2.0. See [LICENSE](LICENSE).
