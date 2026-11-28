# OpenResolve — Product Brief

> v0.4 · 2026-11-28 · Reworks the v0.1 "Identity Directory" design doc from a product angle. Product name: **OpenResolve** (chosen 2026-11-28).
> v0.4 repositions OpenResolve as a standard, general-purpose identity resolution API and SDK. The "for bots and AI agents" framing and the MCP-first wedge are dropped.

## 1. The problem, generalised

Your case is narrow: CI fails on GitHub, and the Slack notifier can't find the person because the GitHub login/email doesn't match the company Slack email.

The general version: **every script, service, workflow and internal tool in a company eventually hits the question "who is this person in the other tool?"** Some examples:

- CI/CD failure → Slack DM to the commit author or PR owner
- Dependabot/CVE alert on a repo → page the owner in Slack or PagerDuty
- Jira ticket assigned from a GitHub issue → which Jira account?
- On-call bot: "@alice in PagerDuty" → her GitHub handle for the hotfix PR review
- Internal tools and admin scripts: "open a ticket for the owner of this repo", "add the PR author to the incident channel"
- Data and sync jobs that join activity across tools (GitHub commits, Jira tickets, Slack threads) per person

Today each team solves it again with a `users.yaml`, a Google Sheet, or by matching on email, which is often wrong. The file goes stale, nobody owns it, and offboarded people keep receiving alerts.

## 2. Pros

| Pro | Why it matters |
|---|---|
| **The pain is universal and repeated** | Every engineering org of 50+ people has this problem, and it shows up again for every new bot. |
| **Small, sharp surface** | One question ("resolve X in tool A to tool B") with one API call or one SDK method. Easy to explain and adopt. |
| **Correctness is a real gap** | Email matching gives you misrouted alerts. Linking on immutable IDs with assurance levels is meaningfully better than the spreadsheet. |
| **A standard beats N scripts** | Every new integration (CI, chatops, internal tools, automation of any kind) needs people lookup with least privilege. One shared, scoped resolver replaces a mapping per tool, and "scoped resolve, not list" is the right default that few tools offer. |
| **Security is a feature** | Offboarding cascade, audit of every lookup, and anti-enumeration turn a liability (a hand-rolled mapping file full of PII) into a control. |
| **Cheap to run** | Postgres plus one stateless service. No heavy infrastructure. |

## 3. Cons and honest risks

| Con / risk | Severity | Notes |
|---|---|---|
| **"Feature, not a product"** | High | Incident tools (PagerDuty, incident.io, Rootly), developer portals (Backstage, Port, Cortex, OpsLevel) and IdPs each solve a slice of the mapping internally. A buyer may ask why they need a separate box. |
| **The IdP may make it moot** | High | With **GitHub Enterprise Managed Users (EMU)**, GitHub accounts are IdP-provisioned, so the mapping is trivial. Okta/Entra app assignments already store "app username" per user. The product's value shrinks as orgs adopt EMU or SCIM everywhere. |
| **Identity governance vendors already build the graph** | Medium | ConductorOne, Lumos, Veza and Opal correlate accounts across SaaS apps for access reviews. They are not real-time lookup APIs for bots, but they could add one. |
| **Hard security review** | Medium | A SaaS service holding a cross-tool people graph is a sensitive vendor. Expect long enterprise sales cycles unless it is self-hostable. |
| **Integration treadmill** | Medium | Each provider (GitHub, Slack, Jira, GitLab, PagerDuty, Linear) is ongoing maintenance as APIs change. |
| **Cold start** | Medium | Useful only once most people are linked. A3 auto-linking (SAML/email) has to cover most people on day one, or adoption stalls. |
| **Willingness to pay** | Medium | Platform teams often prefer a free script. Budget exists in security/compliance, less so in "notifications". |

## 4. Competitive landscape

| Category | Examples | What they do | Gap we fill |
|---|---|---|---|
| IdP / SCIM | Okta, Entra ID, Google Workspace, JumpCloud | Source of truth for who exists. Provision accounts into apps. | No real-time "GitHub ID → Slack ID" API for bots. App usernames are buried in assignment profiles. Not consumer-scoped. |
| GitHub EMU / SAML | GitHub Enterprise Cloud | SAML external identities link GitHub to the IdP | Only the GitHub side. Enterprise-only. Many orgs aren't on EMU. |
| Developer portals | Backstage catalog, Port, Cortex, OpsLevel | `User` entities with annotations (github login, slack id) | Mostly hand-maintained YAML or sync plugins that match on email. No assurance levels, no per-consumer scopes, broad read access. |
| Incident/on-call tools | PagerDuty, incident.io, Rootly, FireHydrant | Internal user mapping for their own workflows | Locked inside one vendor, not reusable by your CI, bots or scripts. |
| Identity governance (IGA) | ConductorOne, Lumos, Veza, Opal | Cross-app account correlation for access reviews | Built for auditors (batch, reports). Not a low-latency, purpose-scoped API for automation. |
| DIY | `users.yaml`, Sheets, email matching | Free, quick | Stale, wrong on email mismatch, no offboarding, PII sprawl. |

**Takeaway:** nobody owns *"a trustworthy, least-privilege people-resolution API for automation."* The pieces exist, but as side features inside bigger products.

## 5. Positioning

**From:** "a people catalog / identity directory" (sounds like an IdP or Backstage competitor, and you lose that fight). Also not "identity resolution for bots and AI agents": that framed a general need as a niche.

**To:** **"The standard identity resolution API and SDK."** An open-source, self-hosted service, plus a drop-in client library, that answers one question safely for any code: *"who is this person in that tool?"* Typical callers are developer tooling: CI and deploy notifications, chatops and on-call bots, internal tools, sync jobs and one-off scripts.

**Wedge: "drop-in SDK + one API call replaces your `users.yaml`."** `pip install openresolve`, then `client.resolve("github:12345", to="slack")`. The first integration takes minutes, and it is correct on day one (immutable ids, assurance levels, offboarding) where the YAML file is not. Every next tool that needs people lookup reuses the same service instead of growing its own mapping.

1. **Position as infrastructure, not a directory.** Lead with the Resolve API, the SDK, assurance levels and per-client scopes. The people table is an implementation detail, not the product.
2. **Developer experience is the product.** A typed SDK (sync and async, caching that honours `fresh_until`, retries on `429`, revocation-aware cache via `GET /v1/events`), a committed OpenAPI spec for other languages, and copy-paste examples. Adopting it must be easier than writing the script.
3. **Open source + self-host first.** This removes the security-review blocker (the data never leaves the customer). It also beats "just write a script" on correctness. Monetise later with a hosted version, SSO/SIEM/dual-approval in an enterprise tier, and support.
4. **Integrate, don't compete.** GitHub Action (`resolve-author-to-slack`), Backstage plugin (feed linked identities into the catalog), Okta/Entra/Google as sources. Be the layer underneath portals, incident tools and automation, whatever calls it (including AI assistants, as one more client with its own scope).
5. **Make EMU a tailwind, not a threat.** When EMU/SAML exists, we auto-link at A3 and the product still adds Slack/Jira/PagerDuty plus scoped access, audit and revoke events.

**Competitive framing, in one line each:**

- **vs IdP / SCIM (Okta, Entra, Google):** they are the source of truth and we consume them. They don't give your code a scoped, real-time "GitHub id → Slack id" call.
- **vs developer portals (Backstage, Port, Cortex):** portals show a catalog to humans, and their user mappings are mostly hand-kept or email-matched. We are the API underneath, and can feed their catalog.
- **vs IGA (ConductorOne, Lumos, Veza):** they correlate accounts in batch for auditors. We answer per-call, low-latency, purpose-scoped lookups for code.
- **vs DIY (`users.yaml`, Sheets, email matching):** same effort to adopt (one SDK call), but correct, offboarding-aware, audited, and shared across every tool instead of copied into each.

**Ideal first customer:** a 100–2,000 person engineering org on Google Workspace or Okta, GitHub Team/Enterprise *without* EMU, Slack, and several in-house bots.

**Kill criteria (re-evaluate after 8 weeks internal use):** under 70% of engineers linked at ≥ A2, or fewer than 2 internal consumers beyond the CI notifier. Either means it's a script, not a product. A third signal: if new consumers keep writing raw HTTP instead of using the SDK, the SDK is not pulling its weight.

## 6. MVP scope (adjusted)

Changes from the v0.1 design doc are marked.

### In
- Data model: people, identities, PII vault (HMAC + encryption), link events, access log
- SCIM 2.0 inbound (Users: create, patch, deactivate) — mocked IdP push in dev
- Provider sync with **mock GitHub and Slack providers** (real API clients behind the same interface)
  - Slack A3 auto-link by IdP-managed email, opt-in with `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1` (otherwise an A0 suggestion)
  - GitHub A3 via SAML external identities
- GitHub A2 self-claim (stubbed OAuth flow for local dev)
- A1 admin manual link with mandatory justification
- A0 heuristic **suggestions** only, never auto-linked
- Conflict detection → freeze + conflict queue
- Resolve API + batch, client scopes from `clients.yaml`, min assurance, per-client quotas, uniform 404
- Deprovision cascade + **outbox events table** *(changed: replaces Pub/Sub; a publisher can drain it later)*
- **Change feed `GET /v1/events`** *(added in v0.4)*: a read-only, refs-only view of the outbox (linked, revoked, deprovisioned) so consumers can invalidate caches early. Opt-in per client (`events: true`)
- **Python SDK** *(added in v0.4, the wedge)*: `pip install openresolve`, sync and async clients, `fresh_until`-aware caching, retries, revocation sync. The server installs with `pip install "openresolve[server]"`
- **Public OpenAPI spec** *(added in v0.4)*: only `/v1`, committed at `docs/openapi.json` and checked in CI; REST reference in `docs/api.md`
- **Admin web UI** *(moved in from v2: needed to operate queues and to demo the product)*: people, identities with assurance, unmapped and conflict queues, audit log
- **"Who resolved me" per person** *(moved in from v2: cheap and a strong trust story)*
- Example consumer: CI notifier script
- **GitHub Action** (`action.yml`, `uses: PawanPatil19/openresolve@<ref>`) and **workload OIDC client auth**: a job signs in with its GitHub Actions OIDC token, matched to a client by an `oidc` block (issuer, audience, claims). Static hashed tokens still work

### Out (next)
- Push delivery of events (webhooks or Pub/Sub) and event retention
- SDKs or generated clients for other languages (TypeScript and Go first), from the committed OpenAPI spec
- OPA/Cedar (MVP uses an in-process YAML policy with the same shape)
- Jira / PagerDuty / GitLab providers, Backstage plugin
- Dual approval, multi-tenant SaaS

## 7. Success metrics (unchanged, plus product signals)

- Engineers linked at ≥ A2: > 90% in 2 weeks
- Misrouted notifications: 0
- Unmapped CI-failure authors: < 5%
- **Product signal:** number of distinct consumers (clients) registered per org. Over 3 means it is infrastructure. 1 means it is a script.
