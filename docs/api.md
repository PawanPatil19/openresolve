# OpenResolve REST API reference

OpenResolve answers one question: *"who is this person in that tool?"* You send a person's account in
one provider (for example GitHub user `12345`) and get back the same person's account in another (for
example Slack user `U0ALICE`), or a uniform `404`.

- Base path: `/v1`. Everything under `/v1` is the public, versioned API.
- Machine-readable spec: [`docs/openapi.json`](openapi.json) (OpenAPI 3.1). A running server also serves
  it at `/openapi.json`, with interactive docs at `/docs`.
- From Python, use the SDK instead of raw HTTP: see [python-sdk.md](python-sdk.md).

The SCIM (`/scim/v2`), admin (`/admin`, `/admin/api`) and person self-service (`/me`) routes are
**internal**: they are for your IdP, your operators and your people, not for integrations. They are left out
of the public spec on purpose (`include_in_schema=False` in `openresolve/main.py`) and may change
without a version bump.

## Contents

- [Authentication](#authentication)
- [Subject refs](#subject-refs)
- [Purposes and scopes](#purposes-and-scopes)
- [Assurance levels](#assurance-levels)
- [POST /v1/resolve](#post-v1resolve)
- [POST /v1/resolve:batch](#post-v1resolvebatch)
- [GET /v1/events](#get-v1events)
- [Errors](#errors)
- [Caching and `fresh_until`](#caching-and-fresh_until)
- [Rate limits](#rate-limits)
- [Audit](#audit)
- [Regenerating the spec](#regenerating-the-spec)

## Authentication

Every `/v1` call needs a bearer token that identifies a **client** registered in the clients file (`OPENRESOLVE_CLIENTS_FILE`; the demo file is `openresolve/demo/clients.yaml`):

```http
Authorization: Bearer <token>
```

A missing, malformed or unknown token gets `401 {"detail":"unauthorized"}` with
`WWW-Authenticate: Bearer`.

A client signs in in one of two ways. It can have both.

**Workload OIDC token** (for CI jobs, such as GitHub Actions). The bearer is the job's OIDC token, a JWT.
The client's `oidc` block says which tokens are its own:

```yaml
clients:
  - id: ci-notifier
    oidc:
      issuer: https://token.actions.githubusercontent.com
      audience: https://openresolve.example.com   # required; unique to this deployment
      claims:                          # all must match; each value is an fnmatch-style glob
        repository_owner_id: "123456789"          # gh api orgs/<org> --jq .id
        repository: "acme/*"
        ref: refs/heads/main
```

The server checks the token's signature against the issuer's keys (from
`{issuer}/.well-known/openid-configuration` and its JWKS; RS256 or ES256 only). It also checks `iss`
exactly, and `aud`, `exp`, `nbf` and `iat` with 60 seconds of leeway. The token must match exactly one
client; none or several gets `401`. When the file loads, the issuer must be `https`, the audience must not be
empty, and at least one claim is required. For GitHub's issuer, an exact numeric `repository_owner_id` is
required, so other GitHub repositories cannot match. Find it with `gh api orgs/<org> --jq .id` (or
`gh api users/<user> --jq .id`). The owner login (`repository_owner`) is not enough on its own: an org can be
renamed and its old name registered by someone else. You can still list it as an extra claim.

Claim values are globs: `*`, `?` and `[...]` are wildcards. To match one of those characters literally, put it
in brackets: `[*]`, `[?]`, `[[]`.

Use an audience that is unique to the deployment, such as the server's URL. Then a token made for one
OpenResolve server does not work at another. The GitHub Action asks for the `url` input as the audience by
default. Other issuers (GKE, other CI systems) work the same way if they publish discovery and JWKS. The
[GitHub Action](github-action.md) requests the token for you.

**Static token.** The clients file stores only its SHA-256 hash (`token_sha256`), so the file can live in Git.
Make a token and its hash with `python -m openresolve.tokens`, and list two hashes while you rotate. A
plain-text `dev_token` is accepted only with `OPENRESOLVE_DEV_MODE=1` (the demo registry uses them).

A bearer that looks like a JWT is checked as an OIDC token first. If it is not a JWT, or no `oidc` block
accepts it, it is checked against the static tokens.

A client entry with a static token looks like this:

```yaml
clients:
  - id: ci-notifier
    token_sha256: 9d118d505a73d39536a91ccf30e7ac6e617ecb6503da3ef41b00be748374cf49   # or a list, to rotate
    purposes: [ci-failure-notification]   # what it may resolve for
    allow:                                # which provider pairs, from -> to
      - { from: github, to: slack }
    min_assurance: A2                     # weakest link it accepts
    events: true                          # may read GET /v1/events
    email: false                          # may see email addresses (default false)
    quota: { per_minute: 600 }            # quota units per 60 seconds (sliding window)
```

## Subject refs

Accounts are addressed by **immutable provider ids**, never by email, login or display name:

| Form | Example | Meaning |
|---|---|---|
| Long | `github:acme:12345` | `provider:tenant:external_id` |
| Short | `github:12345` | `provider:external_id`; the server fills in its default tenant for that provider |

Default tenants come from server settings: `OPENRESOLVE_GITHUB_ORG` (github), `OPENRESOLVE_SLACK_TEAM`
(slack), `OPENRESOLVE_GOOGLE_TENANT` (google), `OPENRESOLVE_MICROSOFT_TENANT` (microsoft). A short ref for
a provider with no default tenant is a `422`.

| Provider | `tenant` | `external_id` |
|---|---|---|
| `github` | org login | numeric user `id` (`databaseId`), not the login |
| `slack` | team id (`T…`) | user id (`U…` / `W…`) |
| `google` | Workspace primary domain, or `consumer` | user `id` (= OIDC `sub`) |
| `microsoft` | Entra tenant id (GUID) | object id (= OIDC `oid`) |

Each part is 1 to 128 characters of `A-Z a-z 0-9 . _ -`; the provider name matches `^[a-z][a-z0-9_-]{0,31}$`.
Responses always use the long form.

## Purposes and scopes

Every resolve names a `purpose`, a short string such as `ci-failure-notification`. A call is allowed only
when **both** hold:

1. `purpose` is in the client's `purposes`, and
2. the pair `(from provider, to provider)` is in the client's `allow` list.

Anything else returns the [uniform 404](#why-404-is-uniform). Purposes are recorded in the access log, so
they double as the answer to "why did this tool look me up?" that people see on their `/me` page.

## Assurance levels

Each link between a person and an account carries an assurance level:

| Level | How the link was made | Resolvable |
|---|---|---|
| `A3` | Provider-asserted: directory email (Google, Entra; Slack only with `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1`) or SAML identity in the provider | yes |
| `A2` | Self-claim: the person signed in to the provider through OAuth | yes |
| `A1` | Admin-linked with a written justification | yes, if the client allows A1 |
| `A0` | Heuristic suggestion only | never; it is not a link |

The `assurance` in a response is the **weaker** of the source and target links. The effective floor for
a call is the client's `min_assurance`, raised (never lowered) by an optional `min_assurance` in the
request. Links that are frozen (in conflict), revoked, or belong to a suspended or deprovisioned person
never resolve.

## POST /v1/resolve

Resolve one subject. Costs 1 quota unit.

Request body:

| Field | Type | Required | Description |
|---|---|---|---|
| `from` | string | yes | Subject ref, long or short form |
| `to` | string | yes | Target provider, e.g. `slack` |
| `purpose` | string | yes | One of the client's purposes |
| `min_assurance` | `A1` \| `A2` \| `A3` | no | Raise the floor for this call |

```bash
curl -s https://openresolve.example.com/v1/resolve \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"from":"github:12345","to":"slack","purpose":"ci-failure-notification"}'
```

`200`:

```json
{"ref": "slack:T0ACME:U0ALICE", "handle": "alice", "email": null, "assurance": "A2", "fresh_until": "2026-11-28T12:15:00Z"}
```

| Field | Description |
|---|---|
| `ref` | Target account, long form. Use this as the key. |
| `handle` | Cached display handle, such as a GitHub login or Slack username. It can change; never key on it. May be `null`. Never an email address. |
| `email` | The account's email address, or `null`. See [Emails](#emails). |
| `assurance` | Weaker of the two links (`A1`/`A2`/`A3`) |
| `fresh_until` | UTC time until which you may cache this answer |

### Emails

Bots should not see staff email addresses unless they need them. So:

- `handle` is never an email. Any handle that contains `@` is `null`. That covers most `google` and
  `microsoft` accounts, whose handle is the primary email or user principal name. Other handles, such as
  a phone-number sign-in name or an account id, are returned.
- `email` is `null` unless the client has `email: true` in the clients file. Then it is the account's directory-verified email: the Google primary email, or the Entra mailbox of a member (never a guest or `#EXT#` account). It is
  never the user principal name. It is `null` when sync has not verified an address for the account (for
  example a personal account linked by self-claim) or the mailbox differs from both the account's handle
  and the person's IdP email, since only a keyed hash of it is stored. Turn it on only for a client that
  sends email.
- GitHub logins and Slack usernames are returned in `handle` as before.

The access log and `GET /v1/events` hold refs only, never emails.

If the person has several accounts in `to`, the highest-assurance, most recently verified one wins.
Otherwise: `404 {"detail":"not_found"}`.

## POST /v1/resolve:batch

Resolve 1 to 50 subjects with the same `to`, `purpose` and `min_assurance`. Each subject costs 1 quota
unit, so a batch of 20 costs 20.

```bash
curl -s https://openresolve.example.com/v1/resolve:batch \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":"slack","purpose":"ci-failure-notification","subjects":["github:12345","github:acme:67890"]}'
```

`200`, results in request order, `null` where a subject did not resolve:

```json
{"results": [{"ref": "slack:T0ACME:U0ALICE", "handle": "alice", "email": null, "assurance": "A3",
              "fresh_until": "2026-11-28T12:15:00Z"}, null]}
```

If the client may not resolve **any** of the subjects' provider pairs for this purpose, the whole request
gets the uniform `404` rather than a list of nulls. A malformed ref anywhere in the list is a `422` for the
whole request.

## GET /v1/events

A feed of link changes, oldest first, for invalidating cached answers early. Only clients with
`events: true` in `clients.yaml` may read it; any other client gets the uniform `404`. Costs 1 quota unit
per call, whatever `limit` is.

| Query param | Default | Range | Description |
|---|---|---|---|
| `after` | `0` | `>= 0` | Return events with `id` greater than this cursor |
| `limit` | `100` | `1..500` | Page size |

```bash
curl -s "https://openresolve.example.com/v1/events?after=40&limit=100" \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN"
```

`200`:

```json
{
  "events": [
    {"id": 41, "type": "identity.revoked", "refs": ["slack:T0ACME:U0ALICE"], "occurred_at": "2026-11-28T12:00:00Z"},
    {"id": 44, "type": "person.deprovisioned", "refs": ["github:acme:12345", "slack:T0ACME:U0BOB"],
     "occurred_at": "2026-11-28T12:01:30Z"}
  ],
  "next": 44
}
```

| `type` | `refs` |
|---|---|
| `identity.linked` | The account that was linked, or whose link was upgraded to a higher assurance |
| `identity.revoked` | The account whose link was removed (by an admin, the person, sync, or a conflict decision) |
| `person.deprovisioned` | Every account the offboarding cascade revoked. Each of them also has its own `identity.revoked` event just before |
| `person.suspended` | The person's live accounts. They stop resolving; the links are kept |
| `person.reactivated` | The person's live accounts, which resolve again after a suspension |

**What a client sees.** The feed is filtered per client so it reveals nothing that `POST /v1/resolve`
would not:

- A ref is served only if its provider appears, on either side, in one of the client's allowed
  `(from, to)` pairs. An event left with no refs is dropped (its id is still covered by `next`).
- Refs of one `person.*` event are served together only when they are connected through the client's
  allowed pairs (for example `github:...` and `slack:...` for a client allowed `github -> slack`).
  Refs that are not connected are split into separate events that **share the same `id`**. A client
  allowed only `github -> slack` and `github -> google` therefore never sees a person's Slack and Google
  accounts in one event unless their GitHub account is in it too.

**Settle window.** On Postgres an event id is allocated when the row is inserted, so a transaction that
commits late can make a smaller id visible after a larger one was served, and a cursor `id > after` would
skip it. The feed therefore serves events only once they are `events_settle_seconds` old
(`OPENRESOLVE_EVENTS_SETTLE_SECONDS`, default `5`), and stops a page at the first younger event. The
trade-off: events reach consumers up to that much later, and a transaction that takes longer than the
window to commit can still be skipped. Raise it if your write transactions can be slow.

How to consume it:

- Store `next` and pass it as `after` on the next poll. When nothing is new, `next` equals `after`.
  Ids increase but are **not contiguous** (internal and filtered events are left out), and one id can
  appear in several entries (see above). Never infer missed events from gaps; always resume from `next`.
- On `identity.revoked`, `person.deprovisioned` or `person.suspended`, drop every cached answer whose
  source or target ref is in `refs`. On `identity.linked` or `person.reactivated`, also drop cached misses
  for those providers so the link shows up sooner.
- Reading does not consume events. Any number of consumers can poll, each with its own cursor.
- The feed carries refs only: no person ids, names, emails, actors or reasons.

## Errors

| Status | Body | When |
|---|---|---|
| `401` | `{"detail":"unauthorized"}` | Missing or unknown bearer token, or an OIDC token that fails a check or does not match exactly one client. Header `WWW-Authenticate: Bearer` |
| `404` | `{"detail":"not_found"}` | Any reason a call yields no answer, including "not permitted" (below) |
| `422` | `{"detail":[{"loc":[...],"msg":"...","type":"..."}]}` | Malformed ref, unknown `min_assurance`, empty or oversized batch, out-of-range query param |
| `429` | `{"detail":"rate_limited"}` | Quota exhausted. Header `Retry-After: <seconds>` |

### Why 404 is uniform

A `404` from `/v1/resolve` means any of: the subject is unknown, has no link to `to`, a link is revoked or
frozen, the person is suspended or deprovisioned, the links are below the assurance floor, **or the client
is not allowed this purpose or provider pair**. The body is byte-for-byte identical in every case, and
`GET /v1/events` answers a client without `events: true` the same way.

This is deliberate. If "not permitted" and "no such person" looked different, a client with a narrow
scope could probe for who exists, or learn which pairs other clients can query. Treat every `404` as
"don't know, fall back" (for example, post to a team channel instead of a DM). The reason is in the
server's access log for operators.

## Caching and `fresh_until`

Each answer carries `fresh_until` (default: 15 minutes after the call, `resolve_ttl_seconds`). You may
cache the answer, keyed on `(from ref, to, purpose)`, until then. After it, resolve again.

To drop an answer sooner, poll [`GET /v1/events`](#get-v1events) and evict on revocations. With both, a
revoked or offboarded person stops getting messages within one poll interval, not one TTL. Cache misses
for a short time too, so a burst of failures for an unmapped author does not burn quota.

The Python SDK has a client-side cache for this (`ResolutionCache`); see [python-sdk.md](python-sdk.md).

## Rate limits

Each client has a quota of `quota.per_minute` units (default 60) over the last 60 seconds:

| Call | Cost |
|---|---|
| `POST /v1/resolve` | 1 |
| `POST /v1/resolve:batch` | 1 per subject |
| `GET /v1/events` | 1 per call |

When a call would exceed the quota it is refused whole with `429` and `Retry-After` (seconds). Throttled
calls are logged. Quotas are counted in the database (`quota_window`), so all replicas share them.
The last 60 seconds are estimated as a sliding window: the previous calendar minute's count, weighted by
how much of it is still inside the last 60 seconds, plus the current minute's count. A burst across a
minute boundary therefore cannot double the limit. `Retry-After` assumes no other traffic from the
client.

## Audit

Every call is written to `access_log` with the client id, purpose, subject ref and result (`hit`, `miss`,
`denied` or `throttled`). Events calls are logged with purpose `events` and subject `events:after=<cursor>`.
People can see which clients resolved them, and for what purpose, at `/me`. Calls rejected with `401` or
`422` are not logged yet.

## Regenerating the spec

`docs/openapi.json` is generated from the app and committed. After changing anything in the public API:

```bash
python scripts/export_openapi.py          # rewrite docs/openapi.json
python scripts/export_openapi.py --check  # exit 1 if it is stale
```

`tests/test_openapi.py` fails when the committed file is out of date, and checks that no admin, SCIM or
`/me` path leaks into it.
