"""OpenResolve: resolve a person's account in one tool to their account in another.

`pip install openresolve` installs only the Python client below (its one dependency is httpx).
The resolver service lives in `openresolve.main` and needs `pip install "openresolve[server]"`;
nothing here imports it.

    from openresolve import Client

    client = Client("https://openresolve.internal", token="...", purpose="ci-failure-notification")
    r = client.resolve("github:12345", to="slack")   # Resolution | None
"""
from openresolve._version import __version__
from openresolve.client import (
    Assurance,
    AsyncClient,
    AuthenticationError,
    Client,
    EventsNotEnabledError,
    InvalidRequestError,
    OpenResolveConnectionError,
    OpenResolveError,
    RateLimitedError,
    Resolution,
    ResolutionCache,
    RevocationEvent,
    ServerError,
    UnexpectedResponseError,
)

__all__ = [
    "AsyncClient",
    "Assurance",
    "AuthenticationError",
    "Client",
    "EventsNotEnabledError",
    "InvalidRequestError",
    "OpenResolveConnectionError",
    "OpenResolveError",
    "RateLimitedError",
    "Resolution",
    "ResolutionCache",
    "RevocationEvent",
    "ServerError",
    "UnexpectedResponseError",
    "__version__",
]
