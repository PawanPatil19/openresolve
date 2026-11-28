# Threat model

This page describes the current alpha (`0.1.0a1`). It says what OpenResolve protects, where trust
changes hands, and how each main threat is handled today. **Gap** marks a threat that is not fully
handled yet. To report a new problem, see [SECURITY.md](../SECURITY.md).

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| The people graph: people, their linked accounts, assurance levels | Database (`person`, `identity`, `provider_account`) | It says who is who across tools. A wrong link sends messages, alerts or access to the wrong person. |
| Staff emails | Database, only as a keyed HMAC and as Fernet ciphertext | Personal data. Bots should not need it. |
| Provider tokens (GitHub, Slack, Google, Microsoft) | Environment variables of the server | They read your org's member lists. The GitHub one can be broad (see below). |
| Client tokens | Callers hold the token. The clients file holds only its SHA-256 hash. | A token lets its holder resolve people for that client's purposes. |
| SCIM token, admin token | Environment variables | SCIM decides who exists. The admin token controls links and conflicts. |
| Audit log (`access_log`, `link_event`, outbox) | Database | It shows who resolved whom and who changed which link. |

## Trust boundaries

1. **IdP to OpenResolve (SCIM).** The IdP is trusted to say who exists and who has left.
2. **Providers to OpenResolve (sync).** Providers are trusted for account ids and for deleted or bot
   flags. Their emails are trusted only under the A3 rules: Google and Entra directory emails, and Slack
   emails only with `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1`.
3. **Clients to the `/v1` API.** Clients are not trusted. Each one is limited to its provider pairs,
   purposes, assurance floor and quota.
4. **People to `/me`.** People sign in with the IdP (OIDC). They can add A2 links by proving control of
   an account with OAuth.
5. **Admins to `/admin`.** Admins are trusted to make A1 links and settle conflicts.
6. **The operator.** Whoever runs the server and the database is fully trusted. OpenResolve does not
   defend against them.

## Threats

### Stolen client token

An attacker with a client's token can resolve people within that client's scope.

- **In place:** the token only works for the client's provider pairs and purposes. Answers below its
  `min_assurance` are not returned. Quotas cap the rate. Every call is in `access_log`. Answers have no
  email unless the client has `email: true`. The clients file stores only hashes, so a leaked file does
  not leak tokens. Two hashes can be listed to rotate without downtime.
- **In place:** GitHub Actions jobs can use their short-lived OIDC token instead of a stored secret
  (an `oidc` block per client, bound to a numeric `repository_owner_id` and optional repo and ref).
- **Gap:** static tokens, where still used, have no expiry. Other OIDC issuers (GKE and so on) should work
  through the same block but have not been tried. Nothing alerts on unusual use; you have to look at the console.

### Compromised admin

An attacker with admin access (an admin's SSO session or the break-glass token) can create A1 links,
settle conflicts and read the console.

- **In place:** A1 links need a written justification. Every link change is in `link_event`, under the
  acting admin (`admin:<email or subject>`, or `admin:token` for the break-glass token). The console signs
  in with the IdP and only admits `OPENRESOLVE_ADMINS` entries or `OPENRESOLVE_ADMIN_GROUP` members (with a
  tenant check for multi-tenant Entra). Changing the admin rules ends SSO admin sessions. Failed token
  attempts are rate-limited per IP, and the token must be at least 32 characters. The person is notified
  through a `person.notify` outbox event. Clients can filter out A1 links with `min_assurance: A2`.
- **Gap:** group membership is only checked at sign-in, so a removed admin keeps access until the session
  ends (8 hours) unless the admin rules change or an operator calls `POST /admin/api/sessions/revoke`. There is no dual approval for manual links. Nothing
  delivers `person.notify` yet, so the person does not actually get a message.

### Malicious self-claim

A person links an account that is not theirs, to receive someone else's messages.

- **In place:** a self-claim needs SSO sign-in and OAuth control of the account, so it gives only A2.
  If the account is already linked to someone else, the link is frozen and goes to the conflict queue.
  Frozen links never resolve. A Slack email match is only an A0 suggestion unless the operator says Slack
  is provisioned from the IdP, and while that setting is off, sync revokes Slack A3 links made under the
  email rule, so an earlier hijack through an edited Slack email does not stay A3. Clients that need more can require `min_assurance: A3`.
- **Gap:** a person can still claim an account they control that no one else has claimed, such as a
  shared or bot account. Only the audit log and the admin queues show it.

### Provider token compromise

An attacker with a provider token can read that provider's member list. With the GitHub token they may
be able to do more.

- **In place:** the docs ask for read-only scopes where the provider has them (Slack `users:read`,
  Google `admin.directory.user.readonly`, Entra `User.Read.All`). Tokens are read from the environment and
  are never written to the database or logs.
- **Gap:** reading GitHub SAML identities needs `admin:org`, which can also change the org. A GitHub App
  with Members: read avoids that, but loses SAML data. Tokens are plain environment variables; there is no
  secret manager integration.

### Enumeration

A client tries many ids to map out the directory.

- **In place:** not found and not permitted return the same `404`. A batch that includes a forbidden
  pair is refused as a whole. Quotas limit the rate. The console shows anomaly signals (high miss ratio,
  runs of sequential ids). The events feed only shows refs the client could already resolve.
- **Gap:** signals are shown, not alerted on. Requests rejected with `401` or `422` are not logged.

### Stale cache after offboarding

A person leaves, but a client keeps using a cached answer.

- **In place:** offboarding in the IdP revokes every link at once and emits `person.deprovisioned`. Each
  answer has a `fresh_until`, at most 15 minutes ahead. Clients with `events: true` can poll
  `/v1/events`, and the SDK's `sync_revocations()` drops cached answers for changed links.
- **Gap:** a client that does not poll the feed can serve an old answer until `fresh_until`, up to
  15 minutes. The feed is poll-only, with no push.

### SCIM token leak

An attacker with the SCIM token can create, change and deprovision people.

- **In place:** the token is compared in constant time and the server refuses to start with the dev
  default. A3 rules need a match to exactly one active person, so a duplicate person with the same email
  stops new A3 links instead of stealing them. SCIM changes go through the same lifecycle code and are
  audited.
- **Gap:** one static token, with no rotation list and no IP allow list. An attacker can deprovision
  people (denial of service), or create a person whose email matches an unlinked account and get an A3
  link to it.

### Other notes

- **Email exposure.** `handle` is never an email address, and only clients with `email: true` get one:
  the directory-verified address, never a user principal name or a guest's address.
  The access log and change feed hold refs only. Stored emails are an HMAC plus ciphertext. **Gap:** the
  encryption key is a local Fernet key, not KMS.
- **Audit tampering.** **Gap:** the audit tables live in the same database as everything else, with no
  tamper evidence and no retention policy. Anyone with database write access can change them.
- **Replay and stolen sessions.** **In place:** login and link states are single-use across replicas (a
  `used_flow` row per consumed state), sessions are server-side rows that logout revokes, and
  `POST /admin/api/sessions/revoke` ends admin sessions at once. **Gap:** OIDC discovery and JWKS caches
  are per process, and syncs are not coordinated across replicas.
