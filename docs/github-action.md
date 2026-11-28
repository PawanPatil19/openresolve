# GitHub Action

The `OpenResolve resolve` action asks your OpenResolve server who a GitHub user is in another tool.
It needs no stored secret: the job signs in with its GitHub Actions OIDC token.

```yaml
- id: who
  uses: PawanPatil19/openresolve@main   # pin a tag or commit sha in real workflows
  with:
    url: https://identity.example.com
    to: slack
    purpose: ci-failure-notification
```

## Inputs

| Input | Required | Default | Meaning |
|---|---|---|---|
| `url` | yes | | Base URL of your OpenResolve server. |
| `to` | yes | | Target provider: `slack`, `google`, `microsoft`, ... |
| `purpose` | yes | | One of the client's `purposes` in the server's clients file. |
| `from` | no | `github:${{ github.actor_id }}` | Subject ref. The default is the user who triggered the run, by numeric id. The short form needs `OPENRESOLVE_GITHUB_ORG` set on the server. |
| `audience` | no | the `url` input | Audience of the OIDC token, without a trailing slash. Must equal the client's `oidc.audience`. |
| `token` | no | empty | A static client token. If empty, the action requests a GitHub OIDC token. |
| `min-assurance` | no | empty | `A1`, `A2` or `A3`. Can only raise the client's floor. |
| `fail-on-miss` | no | `false` | Fail the step when there is no match. |

## Outputs

| Output | Example | Meaning |
|---|---|---|
| `found` | `true` | `true` or `false`. |
| `ref` | `slack:T0ACME:U0ALICE` | Target account as `provider:tenant:external_id`. |
| `external-id` | `U0ALICE` | The account id. Use it to message the person. |
| `handle` | `alice` | Display handle. It can change, so never use it as a key. |
| `assurance` | `A2` | Assurance of the answer. |

A `404` (no match, or the client may not ask) sets `found=false` and the step succeeds, unless
`fail-on-miss` is `true`. A `401`, `403`, `422`, `429` or `5xx` fails the step with a clear message.
The token is masked and never printed.

## Server setup

Register the workflow as a client with an `oidc` block in your clients file. Every claim listed must
match. Each value is an `fnmatch`-style glob: `*`, `?` and `[...]` are wildcards. To match one of those
characters literally, put it in brackets: `[*]`, `[?]`, `[[]`.

```yaml
clients:
  - id: ci-notifier
    oidc:
      issuer: https://token.actions.githubusercontent.com
      audience: https://identity.example.com   # the action's url input
      claims:
        repository_owner_id: "123456789"   # your org's numeric id; required for GitHub
        repository: "acme/*"
        ref: refs/heads/main
    purposes: [ci-failure-notification]
    allow:
      - { from: github, to: slack }
    quota: { per_minute: 600 }
```

Rules the server checks when it loads the file:

- `issuer` is an `https` URL. The server fetches `{issuer}/.well-known/openid-configuration` and the keys it lists.
- `audience` is not empty. Make it unique to this server. The action uses its `url` input by default,
  so set `audience` to the same URL. Then a token made for one server does not work at another.
- `claims` has at least one entry, and every value is a string (quote numbers).
- For GitHub's issuer, `repository_owner_id` is required. It must be the exact numeric id. Without it, any
  repository on GitHub could sign in. Find it with `gh api orgs/<org> --jq .id`, or
  `gh api users/<user> --jq .id` for a personal account. The login (`repository_owner`) does not count on its
  own, because an org can be renamed and its old name taken by someone else. You may add it as an extra claim.

How a token is checked:

- The signature must verify against the issuer's keys (RS256 or ES256 only).
- `iss` must equal the issuer exactly. `aud`, `exp`, `nbf` and `iat` are checked, with 60 seconds of leeway.
- The token must match exactly one client. If it matches none, or several, the call gets `401`.

Tips:

- Prefer numeric ids for other claims too, such as `repository_id` over `repository`. Names can be renamed and reused.
- `ref: refs/heads/main` limits the client to pushes to `main`. Pull request runs have
  `refs/pull/<n>/merge`. Runs from forks get no OIDC token at all.
- A client may have both `token_sha256` and `oidc`. That helps while you move callers over.
- Other issuers (for example GKE or another CI system) work the same way if they publish discovery and JWKS.

## Example: DM the commit author when CI fails

This job DMs the author on Slack with [slackapi/slack-github-action](https://github.com/slackapi/slack-github-action).
When the author is not found it posts to a channel instead. The same file is in
[`examples/github-action.yml`](../examples/github-action.yml).

```yaml
name: ci
on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write   # lets the job request an OIDC token for OpenResolve

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test

      - name: Find the author on Slack
        id: who
        if: failure()
        uses: PawanPatil19/openresolve@main
        with:
          url: https://identity.example.com
          to: slack
          purpose: ci-failure-notification

      - name: Tell them, or the channel
        if: failure()
        uses: slackapi/slack-github-action@v2.1.0
        with:
          method: chat.postMessage
          token: ${{ secrets.SLACK_BOT_TOKEN }}
          payload: |
            channel: ${{ steps.who.outputs.found == 'true' && steps.who.outputs.external-id || vars.CI_FAILURES_CHANNEL_ID }}
            text: "CI failed on ${{ github.repository }}@${{ github.ref_name }}: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}"
```

Posting to a Slack user id sends a DM from your Slack app. The bot token needs `chat:write`.

## Static token

If your server cannot reach GitHub to fetch its keys, or you test against a server on the runner, pass a
static token instead. Store it as a secret:

```yaml
with:
  url: https://identity.example.com
  to: slack
  purpose: ci-failure-notification
  token: ${{ secrets.OPENRESOLVE_TOKEN }}
```

Make a token and its hash with `python -m openresolve.tokens`, and put the hash in the client's `token_sha256`.
