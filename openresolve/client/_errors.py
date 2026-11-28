"""Exceptions raised by the client. A 404 is never an exception: `resolve()` returns None.

The server answers "unknown person", "not linked", "revoked", "below assurance" and "this client may
not ask" with the same 404 on purpose (so the API cannot be used to enumerate the directory); the
client mirrors that by returning None for all of them.
"""
from __future__ import annotations

__all__ = ["AuthenticationError", "EventsNotEnabledError", "InvalidRequestError", "OpenResolveConnectionError",
           "OpenResolveError", "RateLimitedError", "ServerError", "UnexpectedResponseError"]


class OpenResolveError(Exception):
    """Base class for every error raised by the OpenResolve client."""

    def __init__(self, message: str, *, status_code: int | None = None, detail: object = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.detail = detail


class AuthenticationError(OpenResolveError):
    """401: the bearer token is missing, unknown or expired."""


class InvalidRequestError(OpenResolveError):
    """422 (or another 4xx): a malformed ref, an unknown provider name, a bad parameter.

    `detail` carries the server's validation errors.
    """


class RateLimitedError(OpenResolveError):
    """429 after the configured retries. `retry_after` is the server's hint in seconds (or None)."""

    def __init__(self, message: str, *, retry_after: float | None = None, detail: object = None) -> None:
        super().__init__(message, status_code=429, detail=detail)
        self.retry_after = retry_after


class ServerError(OpenResolveError):
    """5xx from the server (after retries for 502/503/504)."""


class OpenResolveConnectionError(OpenResolveError):
    """The server could not be reached or timed out (after retries)."""


class UnexpectedResponseError(OpenResolveError):
    """The server answered 2xx with a body the client does not understand (version skew, proxy page)."""


class EventsNotEnabledError(OpenResolveError):
    """This client is not granted the revocation feed (`GET /v1/events` answered 404).

    Ask the OpenResolve operator to set `events: true` for this client in `config/clients.yaml`, or
    keep cached answers short-lived (for example `Client(..., cache_max_ttl=60)`) so revocations take
    effect quickly without the feed.
    """

    def __init__(self) -> None:
        super().__init__(
            "this client is not granted the revocation feed (GET /v1/events returned 404). Ask the "
            "operator to set `events: true` for it in clients.yaml, or keep the client cache TTL short "
            "(e.g. Client(..., cache_max_ttl=60)) so revoked links stop resolving quickly.",
            status_code=404,
        )
