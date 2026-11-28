"""Asynchronous client (asyncio / anyio), same behaviour as `Client`."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterable
from types import TracebackType
from typing import Any, Self

import httpx

from openresolve.client._base import (
    DEFAULT_EVENTS_PAGE,
    DEFAULT_TIMEOUT,
    MAX_BATCH,
    BaseClient,
    TokenSource,
    chunks,
)
from openresolve.client._cache import DEFAULT_MAX_SIZE, DEFAULT_MAX_TTL, DEFAULT_NEGATIVE_TTL, ResolutionCache
from openresolve.client._errors import EventsNotEnabledError, OpenResolveConnectionError
from openresolve.client._models import AssuranceLike, Resolution, RevocationEvent

__all__ = ["AsyncClient"]


class AsyncClient(BaseClient):
    """Async twin of `Client`; every method that talks to the server is a coroutine.

        async with AsyncClient(url, token=token, purpose="ci-failure-notification") as client:
            r = await client.resolve("github:12345", to="slack")

    Accepts the same arguments as `Client`, except ``http_client`` is an ``httpx.AsyncClient`` and
    ``sleep`` is an async callable (default ``asyncio.sleep``).
    """

    def __init__(
        self,
        base_url: str,
        *,
        token: TokenSource,
        purpose: str | None = None,
        min_assurance: AssuranceLike | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        max_retries: int = 2,
        backoff: float = 0.5,
        max_backoff: float = 8.0,
        max_retry_after: float = 30.0,
        cache: bool | ResolutionCache = True,
        cache_max_ttl: float = DEFAULT_MAX_TTL,
        negative_ttl: float = DEFAULT_NEGATIVE_TTL,
        cache_size: int = DEFAULT_MAX_SIZE,
        http_client: httpx.AsyncClient | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.time,
        events_cursor: int | None = None,
        cache_namespace: str | None = None,
    ) -> None:
        super().__init__(base_url, token=token, purpose=purpose, min_assurance=min_assurance, timeout=timeout,
                         max_retries=max_retries, backoff=backoff, max_backoff=max_backoff,
                         max_retry_after=max_retry_after, cache=cache, cache_max_ttl=cache_max_ttl,
                         negative_ttl=negative_ttl, cache_size=cache_size, clock=clock,
                         events_cursor=events_cursor, cache_namespace=cache_namespace)
        self._owns_http = http_client is None
        self._http = http_client if http_client is not None else httpx.AsyncClient(timeout=timeout)
        self._sleep = sleep

    # --- lifecycle -------------------------------------------------------------------------------

    async def close(self) -> None:
        """Close the connection pool (unless it was passed in as ``http_client``)."""
        if self._owns_http:
            await self._http.aclose()

    async def aclose(self) -> None:
        await self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                        tb: TracebackType | None) -> None:
        await self.close()

    # --- transport -------------------------------------------------------------------------------

    async def _send(self, method: str, path: str, *, json: Any = None, params: dict[str, int] | None = None,
                    idempotent: bool = True) -> httpx.Response:
        attempt = 0
        while True:
            try:
                resp = await self._http.request(method, self._url(path), json=json, params=params,
                                                headers=self._headers())
            except httpx.TransportError as exc:
                delay = self._transport_retry_delay(attempt, idempotent)
                if delay is None:
                    raise OpenResolveConnectionError(
                        f"could not reach OpenResolve at {self.base_url}: {type(exc).__name__}") from exc
                reason = type(exc).__name__
            else:
                delay = self._response_retry_delay(attempt, resp, idempotent)
                if delay is None:
                    return resp
                await resp.aclose()
                reason = str(resp.status_code)
            self._log_retry(method, path, reason, delay, attempt, self.max_retries)
            await self._sleep(delay)
            attempt += 1

    # --- API -------------------------------------------------------------------------------------

    async def resolve(self, ref: str, *, to: str, purpose: str | None = None,
                      min_assurance: AssuranceLike | None = None, use_cache: bool = True) -> Resolution | None:
        """See `Client.resolve`."""
        scope = self._scope(purpose, min_assurance)
        key = self._key(ref, to, scope)
        hit, value = self._cached(key, use_cache)
        if hit:
            return value
        gen = self._generation()
        resp = await self._send("POST", "/v1/resolve", json=self._resolve_body(ref, to, scope))
        result = self._parse_resolve(resp)
        self._store(key, result, use_cache, gen)
        return result

    async def resolve_many(self, refs: Iterable[str], *, to: str, purpose: str | None = None,
                           min_assurance: AssuranceLike | None = None,
                           use_cache: bool = True) -> dict[str, Resolution | None]:
        """See `Client.resolve_many`. Batches are sent one after another to stay inside the quota."""
        scope = self._scope(purpose, min_assurance)
        ordered, found, pending = self._split_cached(refs, to, scope, use_cache)
        for chunk in chunks(pending, MAX_BATCH):
            gen = self._generation()
            resp = await self._send("POST", "/v1/resolve:batch", json=self._batch_body(chunk, to, scope))
            for ref, value in zip(chunk, self._parse_batch(resp, chunk), strict=True):
                found[ref] = value
                self._store(self._key(ref, to, scope), value, use_cache, gen)
        return {ref: found[ref] for ref in ordered}

    async def sync_revocations(self, *, limit: int = DEFAULT_EVENTS_PAGE) -> list[RevocationEvent]:
        """See `Client.sync_revocations`."""
        if self._events_enabled is False:
            return []
        processed: list[RevocationEvent] = []
        while True:
            resp = await self._send("GET", "/v1/events", params=self._events_params(limit))
            if resp.status_code == 404:
                self._events_disabled()
                raise EventsNotEnabledError()
            events, nxt = self._parse_events(resp)
            self._apply_events(events)
            processed.extend(events)
            if not self._advance(nxt, events):
                return processed
