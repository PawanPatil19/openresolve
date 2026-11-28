#!/usr/bin/env python3
"""Async OpenResolve client: resolve concurrently and keep the cache fresh in the background.

    OPENRESOLVE_URL=http://localhost:8000 OPENRESOLVE_TOKEN=dev-ci-notifier-token python examples/async_example.py
"""
from __future__ import annotations

import asyncio
import contextlib
import os

from openresolve import AsyncClient, EventsNotEnabledError


async def keep_cache_fresh(client: AsyncClient, every: float = 30.0) -> None:
    """Background task: evict cached answers as soon as links are revoked."""
    while True:
        try:
            await client.sync_revocations()
        except EventsNotEnabledError:
            return  # not granted the feed: rely on short cache TTLs instead
        await asyncio.sleep(every)


async def main() -> None:
    async with AsyncClient(
        os.getenv("OPENRESOLVE_URL", "http://localhost:8000"),
        token=os.getenv("OPENRESOLVE_TOKEN", "dev-ci-notifier-token"),
        purpose="ci-failure-notification",
    ) as client:
        syncer = asyncio.create_task(keep_cache_fresh(client))
        try:
            # Concurrent single lookups (each one counts against the client's quota).
            refs = ["github:1001", "github:1002", "github:1003"]
            results = await asyncio.gather(*(client.resolve(ref, to="slack") for ref in refs))
            for ref, r in zip(refs, results, strict=True):
                print(f"{ref} -> {r.ref if r else 'not resolvable'}")

            # Or one batched request.
            batch = await client.resolve_many([f"github:{n}" for n in range(1001, 1011)], to="slack")
            print(f"batch: {sum(r is not None for r in batch.values())}/{len(batch)} resolved")
        finally:
            syncer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await syncer


if __name__ == "__main__":
    asyncio.run(main())
