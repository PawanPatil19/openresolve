"""Unit tests for `openresolve.AsyncClient` (httpx.MockTransport; run with asyncio.run, no plugin needed)."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Coroutine
from typing import Any

import httpx
import pytest

from openresolve import (
    AsyncClient,
    AuthenticationError,
    EventsNotEnabledError,
    InvalidRequestError,
    OpenResolveConnectionError,
    RateLimitedError,
)
from tests.test_client import BASE, PURPOSE, TOKEN, FakeClock, event, hit

Handler = Callable[[httpx.Request], httpx.Response]


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(coro)


class Server:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


def make(handler: Handler, **kw) -> tuple[AsyncClient, Server, list[float], FakeClock]:
    server = Server(handler)
    sleeps: list[float] = []
    clock = FakeClock()

    async def sleep(s: float) -> None:
        sleeps.append(s)

    client = AsyncClient(BASE, token=TOKEN, purpose=PURPOSE, sleep=sleep, clock=clock,
                         http_client=httpx.AsyncClient(transport=httpx.MockTransport(server)), **kw)
    return client, server, sleeps, clock


NOT_FOUND = {"detail": "not_found"}


def test_resolve_hit_miss_and_cache():
    def handler(req: httpx.Request) -> httpx.Response:
        frm = json.loads(req.content)["from"]
        return httpx.Response(200, json=hit()) if frm == "github:1" else httpx.Response(404, json=NOT_FOUND)

    async def main() -> None:
        client, server, _, clock = make(handler)
        async with client:
            r = await client.resolve("github:1", to="slack")
            assert r is not None and r.external_id == "U0XYZ" and r.tenant == "T0ACME"
            assert await client.resolve("github:2", to="slack") is None
            await client.resolve("github:1", to="slack")
            await client.resolve("github:2", to="slack")
            assert len(server.requests) == 2  # hit and negative-cached miss
            clock.now += 61
            await client.resolve("github:2", to="slack")
            assert len(server.requests) == 3
            assert server.requests[0].headers["Authorization"] == f"Bearer {TOKEN}"
            assert server.requests[0].headers["User-Agent"].startswith("openresolve-python/")
    run(main())


def test_errors():
    async def main() -> None:
        client, _, _, _ = make(lambda req: httpx.Response(401, json={"detail": "unauthorized"}))
        with pytest.raises(AuthenticationError):
            await client.resolve("github:1", to="slack")
        client, _, _, _ = make(lambda req: httpx.Response(422, json={"detail": [{"msg": "bad"}]}))
        with pytest.raises(InvalidRequestError):
            await client.resolve("x", to="slack")
    run(main())


def test_429_retry_after_and_give_up():
    responses = [httpx.Response(429, headers={"Retry-After": "2"}, json={"detail": "rate_limited"}),
                 httpx.Response(200, json=hit())]

    async def main() -> None:
        client, server, sleeps, _ = make(lambda req: responses.pop(0))
        assert await client.resolve("github:1", to="slack") is not None
        assert sleeps == [2.0] and len(server.requests) == 2

        client, server, sleeps, _ = make(
            lambda req: httpx.Response(429, headers={"Retry-After": "1"}, json={"detail": "rate_limited"}),
            max_retries=1)
        with pytest.raises(RateLimitedError):
            await client.resolve("github:1", to="slack")
        assert sleeps == [1.0] and len(server.requests) == 2
    run(main())


def test_connection_errors_retried_then_raised():
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow")

    async def main() -> None:
        client, server, sleeps, _ = make(handler, max_retries=2)
        with pytest.raises(OpenResolveConnectionError):
            await client.resolve("github:1", to="slack")
        assert len(server.requests) == 3 and len(sleeps) == 2
    run(main())


def test_resolve_many_chunks_in_order():
    def handler(req: httpx.Request) -> httpx.Response:
        subjects = json.loads(req.content)["subjects"]
        return httpx.Response(200, json={"results": [hit(f"slack:T0ACME:U{s[7:]}") for s in subjects]})

    async def main() -> None:
        client, server, _, _ = make(handler)
        refs = [f"github:{i}" for i in range(101)]
        out = await client.resolve_many(refs, to="slack")
        assert list(out) == refs
        assert [len(json.loads(r.content)["subjects"]) for r in server.requests] == [50, 50, 1]
        r = out["github:77"]
        assert r is not None and r.external_id == "U77"
    run(main())


def test_sync_revocations_evicts_and_events_not_enabled():
    pages = {None: {"events": [event(1, "github:acme:1"), event(2, "slack:T0ACME:U0XYZ")], "next": 2},
             2: {"events": [], "next": 2}}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/events":
            after = req.url.params.get("after")
            return httpx.Response(200, json=pages[None if after is None else int(after)])
        frm = json.loads(req.content)["from"]
        return httpx.Response(200, json=hit("slack:T0ACME:U0XYZ" if frm == "github:9" else "slack:T0ACME:UOTHER"))

    async def main() -> None:
        client, server, _, _ = make(handler)
        await client.resolve("github:1", to="slack")   # evicted by source
        await client.resolve("github:9", to="slack")   # evicted by target
        await client.resolve("github:5", to="slack")   # untouched
        events = await client.sync_revocations()
        assert [e.id for e in events] == [1, 2] and client.events_cursor == 2
        n = len(server.requests)
        for ref in ("github:1", "github:9", "github:5"):
            await client.resolve(ref, to="slack")
        assert len(server.requests) == n + 2

        client, server, _, _ = make(lambda req: httpx.Response(404, json=NOT_FOUND))
        with pytest.raises(EventsNotEnabledError):
            await client.sync_revocations()
        assert await client.sync_revocations() == []
        assert len(server.requests) == 1
    run(main())


def test_owned_http_client_closed():
    async def main() -> None:
        async with AsyncClient(BASE, token=TOKEN, purpose=PURPOSE) as c:
            assert not c._http.is_closed
        assert c._http.is_closed
    run(main())



def test_in_flight_answer_is_not_cached_after_an_eviction():
    holder: list[AsyncClient] = []

    def handler(req: httpx.Request) -> httpx.Response:
        holder[0].invalidate("slack:T0ACME:U0XYZ")
        if req.url.path == "/v1/resolve:batch":
            return httpx.Response(200, json={"results": [hit()]})
        return httpx.Response(200, json=hit())

    async def main() -> None:
        client, server, _, _ = make(handler)
        holder.append(client)
        assert await client.resolve("github:1", to="slack") is not None
        assert (await client.resolve_many(["github:2"], to="slack"))["github:2"] is not None
        assert client.cache is not None and len(client.cache) == 0
    run(main())
