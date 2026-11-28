# Changelog

All notable changes to OpenResolve are listed here. The project is alpha: expect breaking changes
between releases.

## 0.1.0a1 (unreleased)

First alpha release.

### Packaging and releases

- OpenResolve is an installable Python package. `pip install openresolve` gives the client SDK, which
  depends only on `httpx`. `pip install "openresolve[server]"` adds the resolver service.
- The demo client registry ships inside the package, so an installed server and `python -m openresolve.seed`
  work outside a checkout.
- A release workflow builds the sdist and wheel, smoke-tests the installed wheel and publishes to PyPI with
  trusted publishing. See [RELEASING.md](RELEASING.md).

### Production by default

- Dev mode is off unless `OPENRESOLVE_DEV_MODE=1`. Without it the server refuses to start while any secret
  has its public dev default, while the clients file is the bundled demo, or while a client has a
  plain-text `dev_token`.
- The clients file stores only a SHA-256 hash of each client token (`token_sha256`). Make a token with
  `python -m openresolve.tokens`. List two hashes to rotate without downtime.
- Two clients sharing a token, or a malformed hash, is refused at load time.

### GitHub Actions without stored secrets

- A client can authenticate with a GitHub Actions OIDC token through an `oidc` block (issuer, audience,
  claims). GitHub's issuer requires a numeric `repository_owner_id`.
- A ready-to-use composite action (`uses: PawanPatil19/openresolve@<ref>`) resolves the commit author.
  See [docs/github-action.md](docs/github-action.md).

### Emails no longer leak through resolve

- **Breaking:** `handle` in `/v1/resolve` and `/v1/resolve:batch` answers is never an email address. A
  handle that contains `@`, as for most Google and Microsoft accounts, is now `null`. Other handles, such
  as logins, usernames or account ids, are unchanged.
- New client setting `email: true` in the clients file. Only such clients get an address, in a new
  `email` field. It is the directory-verified email (Google primary email; Entra mailbox of a member),
  never a user principal name or a guest's address, and `null` when sync has not verified one. Every
  other client gets `email: null`.
- The Python SDK's `Resolution` has a new `email: str | None` field.

### Slack emails need an explicit opt-in

- **Breaking:** Slack profile emails no longer create A3 links by default. Set
  `OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1` only if Slack is provisioned from your IdP. With it off, a Slack
  email match becomes an A0 suggestion for an admin to review.
- **Breaking:** with the setting off, the next successful sync revokes Slack A3 links made earlier under
  the email rule (reason "Slack email trust is off (OPENRESOLVE_SLACK_EMAILS_FROM_IDP)"), with the usual
  audit entry, notification and `identity.revoked` event, and leaves an A0 suggestion for each so an admin
  can re-approve it. Set the setting before upgrading if your Slack is provisioned from the IdP.
- Boolean settings read with the new parser accept `1/true/yes/on` and `0/false/no/off`, in any case.
  Any other value stops the server at startup with a clear error.
- The demo seed (by passing the flag to its sync run) and the demo `docker compose` stack turn it on, so the quickstart still resolves
  `github:1001` to Slack at A3.

### Docs and trust

- Added [SECURITY.md](SECURITY.md) (private reporting through GitHub) and a
  [threat model](docs/threat-model.md).
- The website shows an Alpha badge, links the license and security policy, uses the demo id `github:1001`
  in its samples, and says plainly that a client may serve a cached answer for up to 15 minutes unless it
  polls `/v1/events`.
