# OpenResolve Python SDK

A typed client for the OpenResolve `/v1` API: turn a person's account in one tool into the same
person's account in another (`github:12345` → `slack:T0ACME:U0XYZ`), with caching, retries and
revocation handling built in. Sync (`Client`) and async (`AsyncClient`) flavours share one
implementation. The raw HTTP API is documented in [api.md](api.md).

## Install

```bash
pip install openresolve            # the client only; its sole dependency is httpx
pip install "openresolve[server]"  # the resolver service itself (FastAPI, SQLAlchemy, ...)
```

Until the package is published, install from Git:
`pip install "openresolve @ git+https://github.com/PawanPatil19/openresolve"`.

`import openresolve` never imports server code, so the client is safe to add to any application.
The package ships `py.typed`; mypy and pyright see the full types.

## Quickstart

```python
from openresolve import Client

client = Client("https://openresolve.internal", token="...", purpose="ci-failure-notification")

r = client.resolve("github:12345", to="slack")      # Resolution | None
if r is not None:
    r.ref           # "slack:T0ACME:U0XYZ"   stable, immutable
    r.provider      # "slack"
    r.tenant        # "T0ACME"
    r.external_id   # "U0XYZ"   address people by this, never by handle
    r.handle        # "alice"   display only; may change or be reused; never an email
    r.email         # None      set only if the server lets this client see emails
    r.assurance     # Assurance.A3
    r.fresh_until   # datetime (UTC) the answer is guaranteed until

client.resolve_many(["github:1", "github:2"], to="slack")   # {"github:1": Resolution | None, ...}
client.sync_revocations()                                    # evict cached answers for changed links
client.close()                                               # or use `with Client(...) as client:`
```

Runnable examples: [`examples/quickstart.py`](../examples/quickstart.py),
[`examples/async_example.py`](../examples/async_example.py) and
[`examples/ci_notifier.py`](../examples/ci_notifier.py) (DM the author of a failed CI run).

## API reference

### `Client(base_url, *, token, purpose=None, ...)`

| Argument | Default | Meaning |
|---|---|---|
| `base_url` | required | Server URL, `http://` or `https://`. |
| `token` | required | Bearer token, or a zero-argument callable returning one. A callable is called per request, so it can hand out short-lived workload OIDC tokens. The token is never logged or shown in `repr()`. |
| `purpose` | `None` | Default purpose for every call. It must be one the client is registered for in `clients.yaml`. Each call can override it. |
| `min_assurance` | `None` | Default assurance floor (`"A1"`, `"A2"`, `"A3"` or `Assurance.*`). The server also applies the client's registered floor, and the stricter of the two wins. |
| `timeout` | `5.0` | Per-request timeout in seconds, or an `httpx.Timeout`. Ignored when you pass `http_client`. |
| `max_retries` | `2` | Retries after a 429, a connection error or timeout, or a 502/503/504. |
| `backoff`, `max_backoff` | `0.5`, `8.0` | Exponential backoff base and cap, in seconds, with jitter. |
| `max_retry_after` | `30.0` | If a 429's `Retry-After` is longer than this, raise `RateLimitedError` at once instead of sleeping. |
| `cache` | `True` | `True` gives the client its own cache, `False` turns caching off, and a `ResolutionCache` instance shares one cache between clients. |
| `cache_max_ttl` | `900` | Upper bound, in seconds, on how long a hit is cached. A hit is never kept past its `fresh_until`. |
| `negative_ttl` | `60` | How long a miss (404) is cached. `0` turns negative caching off. |
| `cache_size` | `10000` | Maximum number of cached answers. The least recently used answer is dropped first. |
| `http_client` | `None` | Your own `httpx.Client`, for proxies, mTLS, custom transports or tests. `close()` leaves it open. |
| `sleep`, `clock` | `time.sleep`, `time.time` | Injection points for tests. |
| `events_cursor` | `None` | Resume the revocation feed from a cursor you persisted. |
| `cache_namespace` | `base_url` | Added to every cache key. Answers depend on the client's credentials: share one `ResolutionCache` only between clients with the same credentials, or give each a distinct namespace. |

Methods:

- **`resolve(ref, *, to, purpose=None, min_assurance=None, use_cache=True) -> Resolution | None`**
  sends `POST /v1/resolve`. `ref` is `provider:tenant:external_id` or the short
  `provider:external_id`. Short refs are sent as given, and the server fills in its default tenant.
  The method returns `None` when there is no answer.
- **`resolve_many(refs, *, to, purpose=None, min_assurance=None, use_cache=True) -> dict[str, Resolution | None]`**
  answers what it can from the cache, then sends the rest in `POST /v1/resolve:batch` requests of
  up to 50 refs each. The result keeps input order and collapses duplicates. If the client may not
  resolve that provider pair or purpose at all, every value is `None`.
- **`sync_revocations(*, limit=100) -> list[RevocationEvent]`** pulls `GET /v1/events` from the
  current cursor until the cursor stops advancing, evicts every affected cache entry and returns
  the events it processed (see below).
- **`invalidate(ref) -> int`** and **`clear_cache()`** evict cache entries by hand.
- **`events_cursor`** (read/write) and **`events_enabled`** (`None` until the first sync, then
  `True` or `False`) expose the revocation feed state.
- **`close()`**, and context manager support (`with Client(...) as c:`).

One `Client` is thread-safe and should be shared across a process, because it holds the
connection pool and the cache.

### `AsyncClient`

`AsyncClient` takes the same arguments as `Client`, with two differences: `http_client` is an
`httpx.AsyncClient`, and `sleep` is an async callable (`asyncio.sleep` by default). `resolve`,
`resolve_many`, `sync_revocations` and `close`/`aclose` are coroutines. Use it with
`async with AsyncClient(...) as client:`.

### `Resolution`

`Resolution` is a frozen dataclass: `ref`, `provider`, `tenant` (`None` only if the server returned
a two-part ref), `external_id`, `handle` (`str | None`), `assurance` (`Assurance`),
`fresh_until` (an aware UTC `datetime`) and `email` (`str | None`). `is_fresh(now=None)` returns `True`
until `fresh_until`.

`handle` is never an email address: a handle that contains `@`, as for most Google and Microsoft
accounts, is `None`. `email` is the directory-verified address (Google primary email, Entra mailbox of a
member) and is set only when your client has `email: true` in the server's clients file and sync has
verified one; otherwise it is `None`. See [Emails](api.md#emails).

### `RevocationEvent`

`RevocationEvent` is a frozen dataclass: `id`, `type` (`"identity.revoked"`,
`"person.deprovisioned"`, `"person.suspended"`, `"identity.linked"` or `"person.reactivated"`), `refs`
(a tuple of `provider:tenant:external_id`) and `occurred_at`. Ids increase but are not contiguous, and
one id can appear in more than one event; the client resumes from the server's `next`, never from gaps.

### `Assurance`

`Assurance` is a string enum ordered `A1 < A2 < A3`. It compares with members and with the plain
strings: `r.assurance >= "A2"` works.

| Level | Meaning |
|---|---|
| `A3` | Asserted by the provider (SSO, SCIM, IdP-managed account). |
| `A2` | Claimed by the person and proven over OAuth. |
| `A1` | Linked by an administrator. |

A resolution's assurance is the **weaker** of the two links that produced it. Use `min_assurance` to
require a floor per call. An answer below the floor is a miss (`None`), not an error.

## Caching and revocation

The server stamps every answer with `fresh_until`, 15 minutes ahead by default. That is how long it
guarantees the answer without re-checking. The client caches:

- a **hit** until `min(fresh_until, now + cache_max_ttl)`;
- a **miss** for `negative_ttl` seconds (60 by default), so a burst of lookups for an unlinked
  person costs one request;
- per `(ref as given, to, purpose, min_assurance, cache_namespace)`, in an LRU of `cache_size` entries.

An answer that was in flight while `sync_revocations()` (or `invalidate()` / `clear_cache()`) evicted
entries is returned but not cached, so it cannot bring back a revoked answer.

A link can be revoked before `fresh_until`, for example when someone leaves the company or an admin
unlinks a wrong account. **A consumer that caches must do one of the following:**

1. **Call `sync_revocations()` periodically**, for example every 30 to 60 seconds from a
   background thread or task (see `examples/async_example.py`). The call reads the
   `GET /v1/events` feed and evicts every cached answer whose **source or target** ref appears in an
   event. Short refs such as `github:12345` are matched against full refs such as
   `github:acme:12345`. `person.suspended` evicts like a revocation. On `identity.linked` and
   `person.reactivated`, cached misses for that provider are dropped too, so new or restored links
   show up at once. The cursor lives on the client. Persist `client.events_cursor` if you
   want to resume after a restart.
2. **Or keep `cache_max_ttl` no longer than the delay you can accept between a revocation and
   your process noticing it.** The default of 900 seconds equals the server's default
   `fresh_until`. For notifications that must not reach someone who has left, use something like
   `cache_max_ttl=60`, or `cache=False`.

The feed is granted per client (`events: true` in the clients file). If it is not granted,
the first `sync_revocations()` call raises **`EventsNotEnabledError`**, whose message recommends a
short cache TTL. Later calls return `[]` without contacting the server, so a periodic sync loop
does not keep failing.

## Error handling

A 404 is **never** an exception. The server returns the same 404 for "unknown", "not linked",
"revoked", "below the assurance floor" and "this client may not ask" (so the API cannot be used to
enumerate people), and the client returns `None` for all of them.

| Exception | When |
|---|---|
| `OpenResolveError` | Base class for every error below. It carries `.status_code` and `.detail`. |
| `AuthenticationError` | 401: the token is missing, unknown or expired. |
| `InvalidRequestError` | 422 or another 4xx: a malformed ref, an invalid provider name, a bad parameter. `.detail` holds the server's validation errors. |
| `RateLimitedError` | 429 after the retries run out, or a `Retry-After` longer than `max_retry_after`. `.retry_after` holds the seconds. |
| `ServerError` | 5xx (after retries for 502/503/504). |
| `OpenResolveConnectionError` | The server could not be reached, or timed out, after the retries. |
| `UnexpectedResponseError` | A 2xx response with a body the client does not understand. |
| `EventsNotEnabledError` | `sync_revocations()` was called by a client that is not granted the feed. |

Every call is a read, so 429s, connection errors and 502/503/504 are retried with backoff (up to
`max_retries`). A 429 waits for exactly the server's `Retry-After`. Other errors are not retried.
Retries are logged at INFO level on the `openresolve.client` logger with the method, path and
status only, never the headers or the token.

If a lookup is a convenience rather than a requirement, as in a CI notifier, catch the base class
and fall back:

```python
try:
    r = client.resolve(f"github:{actor_id}", to="slack")
except OpenResolveError:
    r = None   # post to the fallback channel instead
```

## Testing your code

Inject an `httpx.Client` backed by `httpx.MockTransport`. No server or network is needed:

```python
import httpx
from openresolve import Client

def handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ref": "slack:T0ACME:U0XYZ", "handle": "alice",
                                     "assurance": "A3", "fresh_until": "2030-01-01T00:00:00Z"})

client = Client("https://openresolve.test", token="t", purpose="p",
                http_client=httpx.Client(transport=httpx.MockTransport(handler)))
```

## Use without the SDK

Any HTTP client works. Send a bearer token and JSON:

```bash
# One subject
curl -s https://openresolve.internal/v1/resolve \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"from":"github:12345","to":"slack","purpose":"ci-failure-notification"}'
# 200 {"ref":"slack:T0ACME:U0XYZ","handle":"alice","email":null,"assurance":"A3","fresh_until":"2026-11-28T12:15:00Z"}
# 404 {"detail":"not_found"}

# Up to 50 subjects; results in request order, null for no answer
curl -s https://openresolve.internal/v1/resolve:batch \
  -H "Authorization: Bearer $OPENRESOLVE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":"slack","purpose":"ci-failure-notification","min_assurance":"A2","subjects":["github:1","github:2"]}'
# 200 {"results":[{"ref":"slack:T0ACME:U0A","handle":"a","assurance":"A3","fresh_until":"..."},null]}

# Revocation feed (clients with `events: true`); repeat with after=<next> until next stops changing
curl -s "https://openresolve.internal/v1/events?after=0&limit=100" -H "Authorization: Bearer $OPENRESOLVE_TOKEN"
# 200 {"events":[{"id":41,"type":"identity.revoked","refs":["slack:T0ACME:U0XYZ"],"occurred_at":"..."}],"next":41}
```

The rules to follow are the ones the SDK implements: treat 404 as "no answer". On 429, wait
`Retry-After` seconds. Cache no longer than `fresh_until`. Evict on events whose `refs` contain
either side of a cached answer. 401 means the token is bad, and 422 means the request is
malformed.
