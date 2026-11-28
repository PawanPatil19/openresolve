"""Shared plumbing for live provider clients: errors, retries, safe pagination.

Every live client fetches its *complete* listing before returning it. Sync treats an account that is
missing from a listing as deleted, so a client must never hand back a partial list: any failure (HTTP
error, API-level ``ok:false`` / GraphQL ``errors``, malformed payload, network error) raises
``ProviderError`` and the sync of that provider is aborted with nothing marked deleted.
"""
import time
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx

DEFAULT_TIMEOUT = 30.0
MAX_RETRIES = 5
MAX_RETRY_AFTER = 120.0  # never sleep longer than this on one Retry-After


class ProviderError(RuntimeError):
    """A provider listing could not be fetched completely. Sync aborts that provider; nothing is deleted."""

    def __init__(self, message: str, *, status: int | None = None):
        super().__init__(message)
        self.status = status


class ConfigError(ProviderError):
    """A live provider is enabled but its credentials/settings are missing."""


def make_client(client: httpx.Client | None) -> httpx.Client:
    return client if client is not None else httpx.Client(timeout=DEFAULT_TIMEOUT)


def _retry_after(resp: httpx.Response, attempt: int) -> float:
    raw = resp.headers.get("Retry-After")
    try:
        delay = float(raw) if raw is not None else float(2 ** attempt)
    except ValueError:
        delay = float(2 ** attempt)
    return max(0.0, min(delay, MAX_RETRY_AFTER))


def request(client: httpx.Client, method: str, url: str, *, provider: str,
            sleep: Callable[[float], None] = time.sleep, max_retries: int = MAX_RETRIES,
            retry_statuses: tuple[int, ...] = (429, 503), **kwargs) -> httpx.Response:
    """Send a request, honouring ``Retry-After`` on 429/503. Raises ProviderError on failure."""
    for attempt in range(max_retries + 1):
        try:
            resp = client.request(method, url, **kwargs)
        except httpx.HTTPError as e:
            raise ProviderError(f"{provider}: {method} {_redact(url)} failed: {type(e).__name__}: {e}") from e
        if resp.status_code in retry_statuses and attempt < max_retries:
            sleep(_retry_after(resp, attempt))
            continue
        if resp.status_code >= 400:
            raise ProviderError(f"{provider}: {method} {_redact(url)} returned HTTP {resp.status_code}: "
                                f"{resp.text[:200]}", status=resp.status_code)
        return resp
    raise AssertionError("unreachable")  # pragma: no cover


def json_body(resp: httpx.Response, *, provider: str) -> dict:
    try:
        body = resp.json()
    except ValueError as e:
        raise ProviderError(f"{provider}: response is not JSON") from e
    if not isinstance(body, dict):
        raise ProviderError(f"{provider}: unexpected response shape")
    return body


def same_origin(url: str, base: str) -> bool:
    """True when ``url`` has the scheme and host of ``base`` (guards bearer tokens on server-sent next links)."""
    a, b = urlsplit(url), urlsplit(base)
    return (a.scheme, a.netloc.lower()) == (b.scheme, b.netloc.lower())


def _redact(url: str) -> str:
    return url.split("?", 1)[0]
