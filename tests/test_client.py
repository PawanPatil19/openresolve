"""Unit tests for the synchronous Python client (`openresolve.Client`).

Unit tests use `httpx.MockTransport`: no network, no server. One integration test at the bottom runs
the client against the real FastAPI app through `fastapi.testclient.TestClient`.
"""
from __future__ import annotations

import json
import logging
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from openresolve import (
    Assurance,
    AuthenticationError,
    Client,
    EventsNotEnabledError,
    InvalidRequestError,
    OpenResolveConnectionError,
    RateLimitedError,
    Resolution,
    ResolutionCache,
    ServerError,
    __version__,
)

BASE = "https://openresolve.test"
TOKEN = "s3cret-token-value"
PURPOSE = "ci-failure-notification"
T0 = 1_800_000_000.0  # fake "now" (epoch seconds)


class FakeClock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def hit(ref: str = "slack:T0ACME:U0XYZ", *, handle: str | None = "alice", assurance: str = "A3",
        fresh_for: float = 900, now: float = T0) -> dict:
    return {"ref": ref, "handle": handle, "assurance": assurance, "fresh_until": iso(now + fresh_for)}


Handler = Callable[[httpx.Request], httpx.Response]


class Server:
    """Records requests and answers them with `handler`."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.requests]


def make(handler: Handler, **kw) -> tuple[Client, Server, list[float], FakeClock]:
    server = Server(handler)
    sleeps: list[float] = []
    clock = kw.pop("clock", FakeClock())
    client = Client(BASE, token=TOKEN, purpose=PURPOSE, http_client=httpx.Client(transport=httpx.MockTransport(server)),
                    sleep=sleeps.append, clock=clock, **kw)
    return client, server, sleeps, clock


def ok(body: dict) -> Handler:
    return lambda req: httpx.Response(200, json=body)


NOT_FOUND = httpx.Response(404, json={"detail": "not_found"})


# --- import surface -----------------------------------------------------------------------------

def test_package_import_does_not_load_server_modules():
    code = ("import sys, openresolve; "
            "from openresolve import Client, AsyncClient, Resolution, OpenResolveError, __version__; "
            "bad = [m for m in sys.modules if m.split('.')[0] in "
            "('fastapi', 'starlette', 'sqlalchemy', 'pydantic', 'yaml', 'jinja2', 'jwt', 'cryptography') "
            "or (m.startswith('openresolve.') and not m.startswith(('openresolve.client', 'openresolve._version')))]; "
            "assert not bad, bad")
    subprocess.run([sys.executable, "-c", code], check=True)


# --- resolve --------------------------------------------------------------------------------------

def test_resolve_parses_email_field():
    body = {**hit("google:acme.com:1048712", handle=None), "email": "alice@acme.com"}
    client, _, _, _ = make(ok(body))
    r = client.resolve("github:12345", to="google")
    assert r is not None and (r.handle, r.email) == (None, "alice@acme.com")


def test_resolve_hit_parses_resolution_and_sends_request():
    client, server, _, _ = make(ok(hit()))
    r = client.resolve("github:12345", to="slack")
    assert isinstance(r, Resolution)
    assert (r.ref, r.provider, r.tenant, r.external_id, r.handle) == (
        "slack:T0ACME:U0XYZ", "slack", "T0ACME", "U0XYZ", "alice")
    assert r.email is None
    assert r.assurance is Assurance.A3 and r.assurance == "A3"
    assert r.fresh_until == datetime.fromtimestamp(T0 + 900, UTC)
    req = server.requests[0]
    assert req.method == "POST" and str(req.url) == f"{BASE}/v1/resolve"
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    assert req.headers["User-Agent"] == f"openresolve-python/{__version__}"
    assert server.bodies()[0] == {"from": "github:12345", "to": "slack", "purpose": PURPOSE}


def test_resolve_miss_returns_none():
    client, _, _, _ = make(lambda req: NOT_FOUND)
    assert client.resolve("github:999", to="slack") is None


def test_per_call_purpose_and_min_assurance():
    client, server, _, _ = make(ok(hit()), min_assurance="A2")
    client.resolve("github:1", to="slack")
    client.resolve("github:1", to="slack", purpose="other", min_assurance=Assurance.A3)
    assert server.bodies() == [
        {"from": "github:1", "to": "slack", "purpose": PURPOSE, "min_assurance": "A2"},
        {"from": "github:1", "to": "slack", "purpose": "other", "min_assurance": "A3"},
    ]


def test_purpose_required():
    client = Client(BASE, token=TOKEN, http_client=httpx.Client(transport=httpx.MockTransport(ok(hit()))))
    with pytest.raises(ValueError, match="purpose"):
        client.resolve("github:1", to="slack")


def test_token_callable_is_called_per_request():
    tokens = iter(["t1", "t2"])
    server = Server(ok(hit()))
    client = Client(BASE, token=lambda: next(tokens), purpose=PURPOSE, cache=False,
                    http_client=httpx.Client(transport=httpx.MockTransport(server)))
    client.resolve("github:1", to="slack")
    client.resolve("github:1", to="slack")
    assert [r.headers["Authorization"] for r in server.requests] == ["Bearer t1", "Bearer t2"]


def test_assurance_ordering():
    assert Assurance.A1 < Assurance.A2 < Assurance.A3
    assert Assurance.A3 >= "A2" and not Assurance.A1 >= "A2"
    assert max([Assurance.A2, Assurance.A3, Assurance.A1]) is Assurance.A3


# --- errors -------------------------------------------------------------------------------------

def test_401_raises_authentication_error():
    client, _, _, _ = make(lambda req: httpx.Response(401, json={"detail": "unauthorized"}))
    with pytest.raises(AuthenticationError) as exc:
        client.resolve("github:1", to="slack")
    assert exc.value.status_code == 401
    assert TOKEN not in str(exc.value)


def test_422_raises_invalid_request_with_detail():
    detail = [{"loc": ["body", "from"], "msg": "bad ref"}]
    client, _, sleeps, _ = make(lambda req: httpx.Response(422, json={"detail": detail}))
    with pytest.raises(InvalidRequestError) as exc:
        client.resolve("nope", to="slack")
    assert exc.value.status_code == 422 and exc.value.detail == detail
    assert sleeps == []


def test_500_raises_server_error_without_retry():
    client, server, _, _ = make(lambda req: httpx.Response(500, text="boom"))
    with pytest.raises(ServerError):
        client.resolve("github:1", to="slack")
    assert len(server.requests) == 1


# --- retries ------------------------------------------------------------------------------------

def sequence(*responses: httpx.Response | Exception) -> Handler:
    items = list(responses)

    def handler(req: httpx.Request) -> httpx.Response:
        item = items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item
    return handler


def test_429_retries_after_retry_after():
    client, server, sleeps, _ = make(sequence(
        httpx.Response(429, json={"detail": "rate_limited"}, headers={"Retry-After": "3"}),
        httpx.Response(200, json=hit())))
    assert client.resolve("github:1", to="slack") is not None
    assert sleeps == [3.0] and len(server.requests) == 2


def test_429_gives_up_after_max_retries():
    client, server, sleeps, _ = make(
        lambda req: httpx.Response(429, json={"detail": "rate_limited"}, headers={"Retry-After": "1"}),
        max_retries=2)
    with pytest.raises(RateLimitedError) as exc:
        client.resolve("github:1", to="slack")
    assert exc.value.retry_after == 1.0
    assert sleeps == [1.0, 1.0] and len(server.requests) == 3


def test_429_with_long_retry_after_raises_immediately():
    client, server, sleeps, _ = make(
        lambda req: httpx.Response(429, json={"detail": "rate_limited"}, headers={"Retry-After": "120"}))
    with pytest.raises(RateLimitedError) as exc:
        client.resolve("github:1", to="slack")
    assert exc.value.retry_after == 120.0 and sleeps == [] and len(server.requests) == 1


def test_503_and_connection_errors_are_retried():
    client, server, sleeps, _ = make(sequence(
        httpx.Response(503), httpx.ConnectError("refused"), httpx.Response(200, json=hit())))
    assert client.resolve("github:1", to="slack") is not None
    assert len(server.requests) == 3 and len(sleeps) == 2 and all(s > 0 for s in sleeps)


def test_connection_error_after_retries_raises(caplog):
    caplog.set_level(logging.DEBUG, logger="openresolve")
    client, server, _, _ = make(sequence(*[httpx.ConnectError("refused")] * 3))
    with pytest.raises(OpenResolveConnectionError):
        client.resolve("github:1", to="slack")
    assert len(server.requests) == 3
    assert "retrying" in caplog.text and TOKEN not in caplog.text
    assert TOKEN not in repr(client)


# --- batch ----------------------------------------------------------------------------------------

def batch_handler(req: httpx.Request) -> httpx.Response:
    subjects = json.loads(req.content)["subjects"]
    results = [None if int(s.split(":")[-1]) % 3 == 0 else hit(f"slack:T0ACME:U{s.split(':')[-1]}")
               for s in subjects]
    return httpx.Response(200, json={"results": results})


def test_resolve_many_chunks_and_keeps_order():
    client, server, _, _ = make(batch_handler)
    refs = [f"github:{i}" for i in range(120, 0, -1)] + ["github:5"]  # duplicate collapsed
    out = client.resolve_many(refs, to="slack")
    assert list(out) == refs[:-1]
    assert [len(b["subjects"]) for b in server.bodies()] == [50, 50, 20]
    assert all(str(r.url) == f"{BASE}/v1/resolve:batch" for r in server.requests)
    assert out["github:3"] is None
    r7 = out["github:7"]
    assert r7 is not None and r7.external_id == "U7"


def test_resolve_many_uses_cache_and_fills_it():
    client, server, _, _ = make(batch_handler)
    client.resolve_many(["github:1", "github:2"], to="slack")
    out = client.resolve_many(["github:2", "github:4", "github:1"], to="slack")
    assert server.bodies()[1]["subjects"] == ["github:4"]
    assert list(out) == ["github:2", "github:4", "github:1"]
    assert client.resolve("github:1", to="slack") is not None and len(server.requests) == 2


def test_resolve_many_404_means_all_none():
    client, _, _, _ = make(lambda req: NOT_FOUND)
    assert client.resolve_many(["github:1", "github:2"], to="slack") == {"github:1": None, "github:2": None}


def test_resolve_many_empty_and_str_guard():
    client, server, _, _ = make(batch_handler)
    assert client.resolve_many([], to="slack") == {}
    assert server.requests == []
    with pytest.raises(TypeError):
        client.resolve_many("github:1", to="slack")


# --- cache ----------------------------------------------------------------------------------------

def test_cache_hit_avoids_request():
    client, server, _, _ = make(ok(hit()))
    a = client.resolve("github:1", to="slack")
    b = client.resolve("github:1", to="slack")
    assert a == b and len(server.requests) == 1
    client.resolve("github:1", to="slack", use_cache=False)
    client.resolve("github:1", to="slack", purpose="other")  # different scope, different key
    assert len(server.requests) == 3


def test_negative_cache_and_expiry():
    client, server, _, clock = make(lambda req: NOT_FOUND)
    assert client.resolve("github:1", to="slack") is None
    assert client.resolve("github:1", to="slack") is None
    assert len(server.requests) == 1
    clock.now += 61
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2


def test_negative_cache_can_be_disabled():
    client, server, _, _ = make(lambda req: NOT_FOUND, negative_ttl=0)
    client.resolve("github:1", to="slack")
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2


def test_fresh_until_bounds_cache_lifetime():
    client, server, _, clock = make(ok(hit(fresh_for=300)))
    client.resolve("github:1", to="slack")
    clock.now += 299
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 1
    clock.now += 2
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2


def test_max_ttl_caps_fresh_until():
    client, server, _, clock = make(ok(hit(fresh_for=900)), cache_max_ttl=60)
    client.resolve("github:1", to="slack")
    clock.now += 61
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2


def test_already_stale_answer_is_not_cached():
    client, server, _, _ = make(ok(hit(fresh_for=-5)))
    client.resolve("github:1", to="slack")
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2


def test_cache_is_lru_bounded():
    clock = FakeClock()
    cache = ResolutionCache(max_size=2, clock=clock)
    r = Resolution(ref="slack:T:U1", provider="slack", tenant="T", external_id="U1", handle=None,
                   assurance=Assurance.A3, fresh_until=datetime.fromtimestamp(T0, UTC) + timedelta(minutes=5))
    for i in range(3):
        cache.put((f"github:{i}", "slack", PURPOSE, "", BASE), r)
    assert len(cache) == 2
    assert cache.get(("github:0", "slack", PURPOSE, "", BASE)) == (False, None)
    assert cache.get(("github:2", "slack", PURPOSE, "", BASE))[0]


def test_cache_disabled():
    client, server, _, _ = make(ok(hit()), cache=False)
    client.resolve("github:1", to="slack")
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 2 and client.cache is None


# --- revocations ----------------------------------------------------------------------------------

def feed(pages: dict[int | None, dict], resolve_body: dict | None = None) -> Handler:
    """Serve `GET /v1/events` from `pages` keyed by the `after` cursor, and resolve hits otherwise."""
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/events":
            after = req.url.params.get("after")
            return httpx.Response(200, json=pages[None if after is None else int(after)])
        if req.url.path == "/v1/resolve" and resolve_body is None:
            return NOT_FOUND
        return httpx.Response(200, json=resolve_body or hit())
    return handler


def event(id_: int, *refs: str, type_: str = "identity.revoked") -> dict:
    return {"id": id_, "type": type_, "refs": list(refs), "occurred_at": iso(T0)}


def test_sync_revocations_evicts_by_source_ref():
    pages = {None: {"events": [event(1, "github:acme:12345")], "next": 1}, 1: {"events": [], "next": 1}}
    client, server, _, _ = make(feed(pages, hit()))
    client.resolve("github:12345", to="slack")  # short ref; the feed names the full one
    client.resolve("github:777", to="slack")
    events = client.sync_revocations()
    assert [e.id for e in events] == [1] and events[0].refs == ("github:acme:12345",)
    assert client.events_cursor == 1
    n = len(server.requests)
    client.resolve("github:12345", to="slack")
    client.resolve("github:777", to="slack")
    assert len(server.requests) == n + 1  # only the revoked one is re-fetched


def test_sync_revocations_evicts_by_target_ref():
    pages = {None: {"events": [event(1, "slack:T0ACME:U0XYZ")], "next": 1}, 1: {"events": [], "next": 1}}
    client, server, _, _ = make(feed(pages, hit("slack:T0ACME:U0XYZ")))
    client.resolve("github:12345", to="slack")
    client.sync_revocations()
    n = len(server.requests)
    client.resolve("github:12345", to="slack")
    assert len(server.requests) == n + 1


def test_sync_revocations_pages_until_cursor_stops():
    pages = {
        None: {"events": [event(1, "github:acme:1"), event(2, "github:acme:2")], "next": 2},
        2: {"events": [event(3, "github:acme:3", type_="person.deprovisioned")], "next": 3},
        3: {"events": [], "next": 3},
    }
    client, server, _, _ = make(feed(pages), events_cursor=None)
    assert [e.id for e in client.sync_revocations(limit=2)] == [1, 2, 3]
    params = [dict(r.url.params) for r in server.requests]
    assert params == [{"limit": "2"}, {"limit": "2", "after": "2"}, {"limit": "2", "after": "3"}]
    assert client.events_cursor == 3 and client.events_enabled is True
    assert client.sync_revocations(limit=2) == []
    assert dict(server.requests[-1].url.params)["after"] == "3"


def test_identity_linked_evicts_cached_misses_for_that_provider():
    pages = {None: {"events": [event(1, "slack:T0ACME:U0NEW", type_="identity.linked")], "next": 1},
             1: {"events": [], "next": 1}}
    client, server, _, _ = make(feed(pages))  # resolve -> 404
    assert client.resolve("github:5", to="slack") is None
    assert client.resolve("github:5", to="google") is None
    client.sync_revocations()
    n = len(server.requests)
    client.resolve("github:5", to="slack")
    client.resolve("github:5", to="google")
    assert len(server.requests) == n + 1  # slack miss dropped, google miss kept


def test_events_not_enabled_raises_once(caplog):
    client, server, _, _ = make(lambda req: NOT_FOUND)
    with pytest.raises(EventsNotEnabledError, match="cache"):
        client.sync_revocations()
    assert client.events_enabled is False
    n = len(server.requests)
    assert client.sync_revocations() == []
    assert len(server.requests) == n
    assert caplog.text.count("not granted") == 1


# --- lifecycle --------------------------------------------------------------------------------------

def test_context_manager_closes_owned_client_only():
    with Client(BASE, token=TOKEN, purpose=PURPOSE) as c:
        assert not c._http.is_closed
    assert c._http.is_closed
    mine = httpx.Client(transport=httpx.MockTransport(ok(hit())))
    with Client(BASE, token=TOKEN, purpose=PURPOSE, http_client=mine):
        pass
    assert not mine.is_closed


# --- integration: the real FastAPI app ------------------------------------------------------------

@pytest.fixture
def real_app():
    from fastapi.testclient import TestClient

    from openresolve.main import create_app
    from openresolve.services.policy import Client as PolicyClient
    from openresolve.services.policy import ClientRegistry, set_registry
    from openresolve.services.quotas import SlidingWindowLimiter, set_limiter

    set_registry(ClientRegistry([PolicyClient(
        id="sdk-test", purposes=frozenset({PURPOSE}), allow=frozenset({("github", "slack")}),
        min_assurance="A2", per_minute=600, dev_token="dev-sdk-test-token", events=True)]))
    set_limiter(SlidingWindowLimiter())
    app = create_app()
    with TestClient(app) as tc:
        yield tc
    set_registry(None)


def seed_alice(db) -> str:
    from openresolve.models import Assurance as A
    from openresolve.models import Identity, LinkMethod, Person, PersonStatus

    p = Person(idp_issuer="https://idp.example.com", idp_subject="sub-alice", display_name="Alice",
               status=PersonStatus.active)
    db.add(p)
    db.flush()
    accounts = [("github", "acme", "12345", "alice-gh"), ("slack", "T0ACME", "U0XYZ", "alice")]
    for provider, tenant, ext, handle in accounts:
        db.add(Identity(person_id=p.person_id, provider=provider, tenant=tenant, external_id=ext, handle=handle,
                        link_method=LinkMethod.provider_asserted, assurance=A.A3, verified_at=datetime.now(UTC)))
    db.commit()
    return p.person_id


def test_integration_against_real_app(real_app, db):
    tc = real_app
    person_id = seed_alice(db)
    client = Client("http://testserver", token="dev-sdk-test-token", purpose=PURPOSE, http_client=tc)

    r = client.resolve("github:acme:12345", to="slack")
    assert r is not None and (r.ref, r.external_id, r.handle, r.assurance) == (
        "slack:T0ACME:U0XYZ", "U0XYZ", "alice", Assurance.A3)
    assert r.is_fresh()
    assert client.resolve("github:acme:404", to="slack") is None
    out = client.resolve_many(["github:acme:12345", "github:acme:404"], to="slack")
    assert out["github:acme:404"] is None and out["github:acme:12345"] == r
    with pytest.raises(AuthenticationError):
        Client("http://testserver", token="wrong", purpose=PURPOSE, http_client=tc).resolve("github:acme:1", to="slack")
    with pytest.raises(InvalidRequestError):
        client.resolve("not a ref", to="slack")

    probe = tc.get("/v1/events", headers={"Authorization": "Bearer dev-sdk-test-token"})
    if probe.status_code == 404 and probe.json() == {"detail": "Not Found"}:  # FastAPI's no-such-route 404
        pytest.skip("GET /v1/events is not on the server yet")

    from openresolve.services.lifecycle import deprovision_person

    client.sync_revocations()  # catch up with anything already in the feed
    deprovision_person(db, person_id, actor="test", reason="left")
    db.commit()
    assert client.resolve("github:acme:12345", to="slack") == r  # still cached
    events = client.sync_revocations()
    assert any("slack:T0ACME:U0XYZ" in e.refs for e in events)
    assert client.resolve("github:acme:12345", to="slack") is None


# --- review fixes: suspension events, in-flight races, cache namespace, version -----------------------

def test_person_suspended_evicts_and_reactivated_drops_misses():
    pages = {None: {"events": [event(1, "github:acme:12345", "slack:T0ACME:U0XYZ", type_="person.suspended")],
                    "next": 1},
             1: {"events": [event(2, "slack:T0ACME:U0XYZ", type_="person.reactivated")], "next": 2},
             2: {"events": [], "next": 2}}
    answers = [hit(), NOT_FOUND]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/events":
            return feed(pages)(req)
        a = answers.pop(0) if answers else hit()
        return a if isinstance(a, httpx.Response) else httpx.Response(200, json=a)

    client, server, _, _ = make(handler)
    assert client.resolve("github:12345", to="slack") is not None
    assert client.resolve("github:777", to="slack") is None  # cached miss
    client.sync_revocations()
    n = len(server.requests)
    client.resolve("github:12345", to="slack")  # suspension evicted the hit
    client.resolve("github:777", to="slack")    # reactivation dropped the slack miss
    assert len(server.requests) == n + 2


def test_in_flight_answer_is_not_cached_after_an_eviction():
    holder: list[Client] = []

    def handler(req: httpx.Request) -> httpx.Response:
        holder[0].invalidate("slack:T0ACME:U0XYZ")  # a concurrent sync_revocations() evicts mid-request
        if req.url.path == "/v1/resolve:batch":
            return httpx.Response(200, json={"results": [hit()]})
        return httpx.Response(200, json=hit())

    client, server, _, _ = make(handler)
    holder.append(client)
    assert client.resolve("github:1", to="slack") is not None
    assert client.resolve_many(["github:2"], to="slack")["github:2"] is not None
    assert client.cache is not None and len(client.cache) == 0
    client.resolve("github:1", to="slack")
    assert len(server.requests) == 3


def test_shared_cache_is_namespaced_per_client():
    shared = ResolutionCache(clock=FakeClock())
    a, sa, _, _ = make(ok(hit()), cache=shared)
    server_b = Server(ok(hit("slack:T0OTHER:U0B")))
    b = Client("https://other.test", token="other", purpose=PURPOSE, cache=shared, clock=FakeClock(),
               http_client=httpx.Client(transport=httpx.MockTransport(server_b)))
    a.resolve("github:1", to="slack")
    assert b.resolve("github:1", to="slack").ref == "slack:T0OTHER:U0B"  # not a's answer
    assert len(server_b.requests) == 1
    c, sc, _, _ = make(ok(hit()), cache=shared, cache_namespace="team-c")
    c.resolve("github:1", to="slack")
    assert len(sc.requests) == 1 and a.cache_namespace == BASE


def test_version_has_a_single_source():
    import pathlib
    import tomllib

    root = pathlib.Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())
    assert "version" not in project["project"] and project["project"]["dynamic"] == ["version"]
    assert project["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "openresolve._version.__version__"}
    src = (root / "openresolve" / "_version.py").read_text()
    assert "import" not in src and f'__version__ = "{__version__}"' in src
