# Security policy

OpenResolve holds a map of your people and their accounts. We take reports about it seriously.

## Supported versions

OpenResolve is alpha software. Only the latest alpha release gets security fixes. Today that is
`0.1.0a1`. Older builds and old commits do not get fixes. Upgrade to the latest alpha first.

| Version | Supported |
|---|---|
| Latest alpha (`0.1.0a1`) | Yes |
| Anything older | No |

## Report a vulnerability

Please report privately. Do not open a public issue, pull request or discussion.

1. Go to the repository on GitHub: <https://github.com/PawanPatil19/openresolve>.
2. Open the **Security** tab and click **Report a vulnerability**.
3. Describe the problem, the affected version or commit, and the steps to reproduce it.

This opens a private security advisory that only the maintainers can see. We do not take reports by email.

## What to expect

- We acknowledge your report within 3 working days.
- We confirm or rule out the problem and tell you what we plan to do.
- We fix confirmed problems in the latest alpha and publish an advisory once a fix is out.
- We credit you in the advisory, unless you ask us not to.

This is a small project. We will keep you informed, but we cannot promise a fix date.

## Scope

In scope:

- The resolver service in `openresolve/` (REST API, SCIM, admin console, `/me` self-service, provider sync).
- The Python SDK in `openresolve/client/`.
- The release workflow and the published package.
- The documentation, where it tells you to do something unsafe.

Out of scope:

- Anything that needs `OPENRESOLVE_DEV_MODE=1`. Dev mode uses public secrets and tokens on purpose.
- Gaps already listed in the [threat model](docs/threat-model.md) or under "Status and known gaps" in the
  [README](README.md#status-and-known-gaps). Ideas to close them are welcome as normal issues.
- Problems in GitHub, Slack, Google, Microsoft or your IdP themselves.
- The marketing website, unless it serves something harmful.

## Threat model

[docs/threat-model.md](docs/threat-model.md) lists what OpenResolve protects, where the trust boundaries
are, the main threats, and which ones are mitigated or still open.
