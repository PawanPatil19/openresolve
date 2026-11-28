#!/usr/bin/env python3
"""OpenResolve Python client quickstart: one lookup, a batch, and revocation sync.

Run a local server first (see README:
`python -m openresolve.seed && OPENRESOLVE_DEV_MODE=1 uvicorn openresolve.main:app`), then:

    OPENRESOLVE_URL=http://localhost:8000 OPENRESOLVE_TOKEN=dev-ci-notifier-token python examples/quickstart.py
"""
from __future__ import annotations

import os

from openresolve import Assurance, Client, EventsNotEnabledError, OpenResolveError


def main() -> None:
    client = Client(
        os.getenv("OPENRESOLVE_URL", "http://localhost:8000"),
        token=os.getenv("OPENRESOLVE_TOKEN", "dev-ci-notifier-token"),
        purpose="ci-failure-notification",   # what you will do with the answer; checked by the server
        cache_max_ttl=300,                    # keep answers at most 5 minutes (and never past fresh_until)
    )
    with client:
        # 1. One person. None means "no answer" (unknown, unlinked, revoked or not permitted).
        r = client.resolve("github:1001", to="slack")
        if r is None:
            print("github:1001 -> not resolvable")
        else:
            print(f"github:1001 -> {r.ref} (@{r.handle}, assurance {r.assurance}, fresh until {r.fresh_until:%H:%M}Z)")
            print(f"  DM target: team={r.tenant} user={r.external_id}")   # address by id, never by handle
            if r.assurance >= Assurance.A3:
                print("  provider-asserted link: safe for sensitive notifications")

        # 2. Many people at once: one request per 50 refs, answers in input order.
        refs = [f"github:{n}" for n in range(1001, 1006)]
        for ref, res in client.resolve_many(refs, to="slack").items():
            print(f"{ref:>12} -> {res.ref if res else '-'}")

        # 3. Stricter floor for one call.
        strict = client.resolve("github:1002", to="slack", min_assurance="A3")
        print("A3 only:", strict.ref if strict else "no A3 answer")

        # 4. Revocations: evict cached answers for links that changed. Call this periodically.
        try:
            events = client.sync_revocations()
            print(f"processed {len(events)} change events; cursor now {client.events_cursor}")
        except EventsNotEnabledError as exc:
            print(f"revocation feed not enabled for this client: {exc}")


if __name__ == "__main__":
    try:
        main()
    except OpenResolveError as exc:
        raise SystemExit(f"OpenResolve error: {exc}") from None
