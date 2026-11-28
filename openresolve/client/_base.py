"""Logic shared by `Client` and `AsyncClient`: configuration, request bodies, response handling,
retry decisions, caching and revocation bookkeeping. Nothing here performs I/O."""
from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from openresolve._version import __version__
from openresolve.client._cache import (
    DEFAULT_MAX_SIZE,
    DEFAULT_MAX_TTL,
    DEFAULT_NEGATIVE_TTL,
    CacheKey,
    ResolutionCache,
)
from openresolve.client._errors import (
    AuthenticationError,
    InvalidRequestError,
    RateLimitedError,
    ServerError,
    UnexpectedResponseError,
)
from openresolve.client._models import (
    AssuranceLike,
    Resolution,
    RevocationEvent,
    parse_assurance,
    parse_event,
    parse_resolution,
    split_ref,
)

logger = logging.getLogger("openresolve.client")

MAX_BATCH = 50                       # server limit for POST /v1/resolve:batch
RETRYABLE_STATUS = frozenset({502, 503, 504})
USER_AGENT = f"openresolve-python/{__version__}"
DEFAULT_TIMEOUT = 5.0
DEFAULT_EVENTS_PAGE = 100

TokenSource = str | Callable[[], str]


@dataclass(frozen=True, slots=True)
class Scope:
    """The (purpose, min_assurance) a call runs under, after applying client defaults."""
    purpose: str
    min_assurance: str | None


def chunks(items: list[str], size: int) -> Iterator[list[str]]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _detail(resp: httpx.Response) -> object:
    try:
        body = resp.json()
    except ValueError:
        return None
    return body.get("detail") if isinstance(body, dict) else body


class BaseClient:
    """Configuration and pure helpers; subclasses add the sync or async transport loop."""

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
        clock: Callable[[], float] = time.time,
        events_cursor: int | None = None,
        cache_namespace: str | None = None,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if not token:
            raise ValueError("token is required")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.base_url = base_url.rstrip("/")
        # Part of every cache key, so clients sharing one ResolutionCache never read each other's answers
        # unless they use the same namespace (default: the server URL). See `Client` docs.
        self.cache_namespace = self.base_url if cache_namespace is None else cache_namespace
        self._token = token
        self.purpose = purpose
        self.min_assurance = None if min_assurance is None else str(parse_assurance(min_assurance))
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff
        self.max_backoff = max_backoff
        self.max_retry_after = max_retry_after
        self._clock = clock
        if isinstance(cache, ResolutionCache):
            self.cache: ResolutionCache | None = cache
        elif cache:
            self.cache = ResolutionCache(max_size=cache_size, max_ttl=cache_max_ttl,
                                         negative_ttl=negative_ttl, clock=clock)
        else:
            self.cache = None
        self._events_cursor = events_cursor
        self._events_enabled: bool | None = None

    def __repr__(self) -> str:  # never include the token
        return f"{type(self).__name__}(base_url={self.base_url!r}, purpose={self.purpose!r})"

    # --- revocation feed state ------------------------------------------------------------------

    @property
    def events_cursor(self) -> int | None:
        """Position in the revocation feed. Persist it to resume `sync_revocations()` after a restart."""
        return self._events_cursor

    @events_cursor.setter
    def events_cursor(self, value: int | None) -> None:
        self._events_cursor = value

    @property
    def events_enabled(self) -> bool | None:
        """True/False once `sync_revocations()` has learnt whether this client may read the feed; None before."""
        return self._events_enabled

    # --- request building -----------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        token = self._token() if callable(self._token) else self._token
        return {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT, "Accept": "application/json"}

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _scope(self, purpose: str | None, min_assurance: AssuranceLike | None) -> Scope:
        p = purpose if purpose is not None else self.purpose
        if not p:
            raise ValueError("purpose is required: pass purpose= to the call or to the client")
        ma = self.min_assurance if min_assurance is None else str(parse_assurance(min_assurance))
        return Scope(p, ma)

    def _key(self, ref: str, to: str, scope: Scope) -> CacheKey:
        return (ref, to, scope.purpose, scope.min_assurance or "", self.cache_namespace)

    @staticmethod
    def _resolve_body(ref: str, to: str, scope: Scope) -> dict[str, Any]:
        body: dict[str, Any] = {"from": ref, "to": to, "purpose": scope.purpose}
        if scope.min_assurance:
            body["min_assurance"] = scope.min_assurance
        return body

    @staticmethod
    def _batch_body(refs: list[str], to: str, scope: Scope) -> dict[str, Any]:
        body: dict[str, Any] = {"to": to, "purpose": scope.purpose, "subjects": refs}
        if scope.min_assurance:
            body["min_assurance"] = scope.min_assurance
        return body

    def _events_params(self, limit: int) -> dict[str, int]:
        params = {"limit": limit}
        if self._events_cursor is not None:
            params["after"] = self._events_cursor
        return params

    # --- cache ------------------------------------------------------------------------------------

    def _cached(self, key: CacheKey, use_cache: bool) -> tuple[bool, Resolution | None]:
        if self.cache is None or not use_cache:
            return False, None
        return self.cache.get(key)

    def _generation(self) -> int | None:
        """Cache generation to capture before a request and pass to `_store`."""
        return self.cache.generation if self.cache is not None else None

    def _store(self, key: CacheKey, value: Resolution | None, use_cache: bool, generation: int | None) -> None:
        if self.cache is not None and use_cache:
            self.cache.put(key, value, generation=generation)

    def _split_cached(self, refs: Iterable[str], to: str, scope: Scope,
                      use_cache: bool) -> tuple[list[str], dict[str, Resolution | None], list[str]]:
        """Dedupe `refs` (keeping order) and answer what the cache can. Returns (ordered, found, pending)."""
        if isinstance(refs, str):
            raise TypeError("resolve_many() takes a list of refs, not a single string")
        ordered = list(dict.fromkeys(refs))
        found: dict[str, Resolution | None] = {}
        pending: list[str] = []
        for ref in ordered:
            hit, value = self._cached(self._key(ref, to, scope), use_cache)
            if hit:
                found[ref] = value
            else:
                pending.append(ref)
        return ordered, found, pending

    def clear_cache(self) -> None:
        """Forget every cached answer."""
        if self.cache is not None:
            self.cache.clear()

    def invalidate(self, ref: str) -> int:
        """Forget cached answers that mention `ref` as source or target. Returns how many were dropped."""
        return self.cache.evict_ref(ref) if self.cache is not None else 0

    # --- retries ---------------------------------------------------------------------------------

    def _backoff_delay(self, attempt: int) -> float:
        base: float = min(self.max_backoff, self.backoff * (2 ** attempt))
        return base * (0.5 + random.random() / 2)  # noqa: S311 - jitter, not crypto

    def _retry_after(self, resp: httpx.Response) -> float | None:
        value = resp.headers.get("Retry-After")
        if not value:
            return None
        try:
            return max(0.0, float(value))
        except ValueError:
            pass
        try:
            return max(0.0, parsedate_to_datetime(value).timestamp() - self._clock())
        except (TypeError, ValueError):
            return None

    def _response_retry_delay(self, attempt: int, resp: httpx.Response, idempotent: bool) -> float | None:
        """Seconds to wait before retrying `resp`, or None to stop and handle it."""
        if attempt >= self.max_retries:
            return None
        if resp.status_code == 429:
            hint = self._retry_after(resp)
            if hint is None:
                return self._backoff_delay(attempt)
            return hint if hint <= self.max_retry_after else None
        if idempotent and resp.status_code in RETRYABLE_STATUS:
            return self._backoff_delay(attempt)
        return None

    def _transport_retry_delay(self, attempt: int, idempotent: bool) -> float | None:
        if not idempotent or attempt >= self.max_retries:
            return None
        return self._backoff_delay(attempt)

    @staticmethod
    def _log_retry(method: str, path: str, reason: str, delay: float, attempt: int, total: int) -> None:
        logger.info("openresolve: %s %s got %s; retrying in %.2fs (retry %d/%d)",
                    method, path, reason, delay, attempt + 1, total)

    # --- response handling -----------------------------------------------------------------------

    def _raise_for_status(self, resp: httpx.Response) -> None:
        """Raise the matching OpenResolveError for any non-2xx except 404 (callers handle 404)."""
        code = resp.status_code
        if code < 400 or code == 404:
            return
        detail = _detail(resp)
        path = resp.request.url.path if resp.request else ""
        if code == 401:
            raise AuthenticationError("authentication failed: missing, unknown or expired token",
                                      status_code=code, detail=detail)
        if code == 429:
            retry_after = self._retry_after(resp)
            raise RateLimitedError(f"rate limited by the server (Retry-After: {retry_after})",
                                   retry_after=retry_after, detail=detail)
        if code >= 500:
            raise ServerError(f"server error {code} from {path}", status_code=code, detail=detail)
        raise InvalidRequestError(f"request rejected ({code}) by {path}: {detail}", status_code=code,
                                  detail=detail)

    @staticmethod
    def _json(resp: httpx.Response) -> Any:
        try:
            return resp.json()
        except ValueError:
            raise UnexpectedResponseError(f"expected JSON from {resp.request.url.path}, got "
                                          f"{resp.headers.get('content-type', 'no content type')}",
                                          status_code=resp.status_code) from None

    def _parse_resolve(self, resp: httpx.Response) -> Resolution | None:
        if resp.status_code == 404:
            return None
        self._raise_for_status(resp)
        try:
            return parse_resolution(self._json(resp))
        except ValueError as exc:
            raise UnexpectedResponseError(str(exc), status_code=resp.status_code) from None

    def _parse_batch(self, resp: httpx.Response, refs: list[str]) -> list[Resolution | None]:
        if resp.status_code == 404:  # client may not resolve this pair/purpose: uniform not-found
            return [None] * len(refs)
        self._raise_for_status(resp)
        data = self._json(resp)
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list) or len(results) != len(refs):
            raise UnexpectedResponseError("batch response does not match the request",
                                          status_code=resp.status_code)
        try:
            return [None if item is None else parse_resolution(item) for item in results]
        except ValueError as exc:
            raise UnexpectedResponseError(str(exc), status_code=resp.status_code) from None

    def _parse_events(self, resp: httpx.Response) -> tuple[list[RevocationEvent], int | None]:
        self._raise_for_status(resp)
        data = self._json(resp)
        if not isinstance(data, dict) or not isinstance(data.get("events"), list):
            raise UnexpectedResponseError("events response has no `events` list", status_code=resp.status_code)
        try:
            events = [parse_event(e) for e in data["events"]]
            nxt = data.get("next")
            return events, None if nxt is None else int(nxt)
        except (TypeError, ValueError) as exc:
            raise UnexpectedResponseError(f"malformed events response: {exc}",
                                          status_code=resp.status_code) from None

    def _events_disabled(self) -> None:
        first = self._events_enabled is not False
        self._events_enabled = False
        if first:
            logger.warning("openresolve: this client is not granted GET /v1/events; revocations will only "
                           "take effect when cached answers expire. Keep cache_max_ttl short.")

    def _apply_events(self, events: list[RevocationEvent]) -> int:
        """Evict cached answers affected by `events`. Returns the number of entries dropped."""
        self._events_enabled = True
        if self.cache is None:
            return 0
        dropped = 0
        for event in events:
            dropped += self.cache.evict_refs(event.refs)
            # person.suspended is handled like a revocation by the eviction above.
            if event.type in ("identity.linked", "person.reactivated"):
                # A new (or restored) link can turn an earlier "not found" into a hit for that provider.
                for provider in {self._provider(r) for r in event.refs}:
                    dropped += self.cache.evict_misses(to=provider)
        return dropped

    @staticmethod
    def _provider(ref: str) -> str:
        try:
            return split_ref(ref)[0]
        except ValueError:
            return ref

    def _advance(self, nxt: int | None, events: list[RevocationEvent]) -> bool:
        """Move the cursor; True while the feed may have more pages."""
        if nxt is None:
            return False
        if self._events_cursor is not None and nxt <= self._events_cursor:
            return False
        self._events_cursor = nxt
        return bool(events)
