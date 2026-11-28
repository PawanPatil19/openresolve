"""Synchronous client."""
from __future__ import annotations

import time
from collections.abc import Callable, Iterable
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

__all__ = ["Client"]


class Client(BaseClient):
    """Resolve a person's account in one tool to their account in another.

        client = Client("https://openresolve.internal", token="...", purpose="ci-failure-notification")
        r = client.resolve("github:12345", to="slack")   # Resolution | None

    Thread-safe: one instance can be shared by every thread of a process. Use it as a context
    manager, or call `close()`, to release the connection pool.

    Args:
        base_url: Server URL, e.g. ``https://openresolve.internal``.
        token: Bearer token, or a zero-argument callable returning one (called per request, so it
            can hand out short-lived OIDC tokens). Never logged.
        purpose: Default purpose for every call; must be one this client is registered for.
        min_assurance: Default floor (``"A1"``/``"A2"``/``"A3"``). The server also enforces the
            client's registered floor; the effective floor is the stricter of the two.
        timeout: Per-request timeout in seconds (ignored when ``http_client`` is given).
        max_retries: Retries for 429 (honouring Retry-After), connection errors and 502/503/504.
        backoff, max_backoff: Exponential backoff base and cap, in seconds (with jitter).
        max_retry_after: Give up at once (``RateLimitedError``) when the server asks to wait longer.
        cache: True for a private cache, False for none, or a ``ResolutionCache`` to share.
        cache_max_ttl: Cap on how long a hit is cached (it is never kept past ``fresh_until``).
        negative_ttl: How long a "not found" is cached; 0 disables negative caching.
        cache_size: Maximum number of cached answers (LRU).
        http_client: Your own ``httpx.Client`` (proxies, mTLS, transports). Not closed by ``close()``.
        sleep, clock: Injectable for tests.
        events_cursor: Resume the revocation feed from a persisted cursor.
        cache_namespace: Added to every cache key (default: ``base_url``). Answers depend on the
            caller's credentials, so share one ``ResolutionCache`` only between clients with the same
            credentials, or give each a distinct namespace.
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
        http_client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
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
        self._http = http_client if http_client is not None else httpx.Client(timeout=timeout)
        self._sleep = sleep

    # --- lifecycle -------------------------------------------------------------------------------

    def close(self) -> None:
        """Close the connection pool (unless it was passed in as ``http_client``)."""
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    # --- transport -------------------------------------------------------------------------------

    def _send(self, method: str, path: str, *, json: Any = None, params: dict[str, int] | None = None,
              idempotent: bool = True) -> httpx.Response:
        attempt = 0
        while True:
            try:
                resp = self._http.request(method, self._url(path), json=json, params=params,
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
                resp.close()
                reason = str(resp.status_code)
            self._log_retry(method, path, reason, delay, attempt, self.max_retries)
            self._sleep(delay)
            attempt += 1

    # --- API -------------------------------------------------------------------------------------

    def resolve(self, ref: str, *, to: str, purpose: str | None = None,
                min_assurance: AssuranceLike | None = None, use_cache: bool = True) -> Resolution | None:
        """Resolve ``ref`` (e.g. ``"github:12345"`` or ``"github:acme:12345"``) to the same person's
        account in provider ``to``. Returns None when there is no answer *or* this client may not ask
        (the server does not distinguish the two)."""
        scope = self._scope(purpose, min_assurance)
        key = self._key(ref, to, scope)
        hit, value = self._cached(key, use_cache)
        if hit:
            return value
        gen = self._generation()
        result = self._parse_resolve(self._send("POST", "/v1/resolve", json=self._resolve_body(ref, to, scope)))
        self._store(key, result, use_cache, gen)
        return result

    def resolve_many(self, refs: Iterable[str], *, to: str, purpose: str | None = None,
                     min_assurance: AssuranceLike | None = None,
                     use_cache: bool = True) -> dict[str, Resolution | None]:
        """Resolve many refs at once. Returns ``{ref: Resolution | None}`` in input order (duplicates
        collapsed). Cached answers are reused; the rest go out in batches of 50."""
        scope = self._scope(purpose, min_assurance)
        ordered, found, pending = self._split_cached(refs, to, scope, use_cache)
        for chunk in chunks(pending, MAX_BATCH):
            gen = self._generation()
            resp = self._send("POST", "/v1/resolve:batch", json=self._batch_body(chunk, to, scope))
            for ref, value in zip(chunk, self._parse_batch(resp, chunk), strict=True):
                found[ref] = value
                self._store(self._key(ref, to, scope), value, use_cache, gen)
        return {ref: found[ref] for ref in ordered}

    def sync_revocations(self, *, limit: int = DEFAULT_EVENTS_PAGE) -> list[RevocationEvent]:
        """Pull new events from ``GET /v1/events`` and evict every cached answer they affect.

        Call it periodically (e.g. every 30-60 s) when you cache answers; the cursor is kept on the
        client (``events_cursor``). Returns the events processed.

        Raises ``EventsNotEnabledError`` the first time if this client is not granted the feed; later
        calls return ``[]`` without contacting the server.
        """
        if self._events_enabled is False:
            return []
        processed: list[RevocationEvent] = []
        while True:
            resp = self._send("GET", "/v1/events", params=self._events_params(limit))
            if resp.status_code == 404:
                self._events_disabled()
                raise EventsNotEnabledError()
            events, nxt = self._parse_events(resp)
            self._apply_events(events)
            processed.extend(events)
            if not self._advance(nxt, events):
                return processed
