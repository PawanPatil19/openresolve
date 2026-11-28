#!/usr/bin/env python3
"""Example consumer: DM the author of a failed GitHub Actions run on Slack.

Uses the OpenResolve Python client (`pip install openresolve`; it only depends on httpx).

Inputs come from the GitHub Actions environment or CLI flags:
  GITHUB_ACTOR_ID, GITHUB_REPOSITORY, GITHUB_RUN_ID   (set by Actions)
  OPENRESOLVE_URL          resolve API base URL   (default http://localhost:8000)
  OPENRESOLVE_TOKEN        bearer token; MVP: the client's dev token. Production: the job's OIDC token.
  SLACK_NOTIFY_URL   notification service; if unset, the message is printed instead
  FALLBACK_CHANNEL   where to post when the author is not resolvable (default #ci-failures)

Usage: python examples/ci_notifier.py --actor-id 12345 --repo acme/api --run-id 42
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import httpx

from openresolve import Client, OpenResolveError, Resolution

PURPOSE = "ci-failure-notification"


def resolve_author(api: str, token: str, actor_id: str) -> Resolution | None:
    """Return the Slack identity for a GitHub user id, or None when not resolvable."""
    # One lookup per process, so there is nothing to cache; a long-running bot would keep one Client.
    with Client(api, token=token, purpose=PURPOSE, timeout=5.0, cache=False) as client:
        return client.resolve(f"github:{actor_id}", to="slack")


def send(notify_url: str | None, message: dict) -> None:
    if not notify_url:
        print("[dry-run] would send:", json.dumps(message, indent=2))
        return
    httpx.post(notify_url, json=message, timeout=5.0).raise_for_status()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--actor-id", default=os.getenv("GITHUB_ACTOR_ID"))
    p.add_argument("--repo", default=os.getenv("GITHUB_REPOSITORY", "unknown/repo"))
    p.add_argument("--run-id", default=os.getenv("GITHUB_RUN_ID", "0"))
    p.add_argument("--api", default=os.getenv("OPENRESOLVE_URL", "http://localhost:8000"))
    p.add_argument("--token", default=os.getenv("OPENRESOLVE_TOKEN", "dev-ci-notifier-token"))
    p.add_argument("--fallback-channel", default=os.getenv("FALLBACK_CHANNEL", "#ci-failures"))
    args = p.parse_args(argv)
    if not args.actor_id:
        p.error("--actor-id or GITHUB_ACTOR_ID is required")

    run_url = f"https://github.com/{args.repo}/actions/runs/{args.run_id}"
    text = f"CI failed in {args.repo}: {run_url}"
    try:
        target = resolve_author(args.api, args.token, args.actor_id)
    except OpenResolveError as exc:  # never fail the job because of the notifier
        print(f"resolve failed ({exc}); using fallback channel", file=sys.stderr)
        target = None

    if target:
        # target.ref is slack:<team>:<user_id>; DM by the immutable user id, never the handle.
        message = {"type": "dm", "user": target.external_id, "text": text, "assurance": str(target.assurance)}
    else:
        message = {"type": "channel", "channel": args.fallback_channel,
                   "text": f"{text} (author not linked to Slack)"}
    send(os.getenv("SLACK_NOTIFY_URL"), message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
