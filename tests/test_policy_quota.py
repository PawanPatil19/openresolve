"""Unit tests for the client policy and the rate limiter."""
import threading

import pytest

from openresolve.services.policy import Client, ClientRegistry, get_registry, load_registry, set_registry
from openresolve.services.quotas import SlidingWindowLimiter
from openresolve.services.resolver import effective_floor, parse_ref


class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def reg():
    return load_registry()


def test_load_clients_yaml(reg):
    ci = reg.get("ci-notifier")
    assert ci.purposes == {"ci-failure-notification"}
    assert ci.allow == {("github", "slack"), ("github", "microsoft"), ("github", "google")}
    assert (ci.min_assurance, ci.per_minute) == ("A2", 600)
    assert reg.get("cve-agent").min_assurance == "A3"


def test_authenticate(reg):
    assert reg.authenticate("dev-ci-notifier-token").id == "ci-notifier"
    assert reg.authenticate("dev-cve-agent-token").id == "cve-agent"
    for bad in [None, "", "dev-ci-notifier-token ", "nope"]:
        assert reg.authenticate(bad) is None


def test_authorize(reg):
    ci = reg.get("ci-notifier")
    assert reg.authorize(ci, "github", "slack", "ci-failure-notification")
    assert not reg.authorize(ci, "slack", "github", "ci-failure-notification")
    assert not reg.authorize(ci, "github", "slack", "vuln-owner-lookup")


def test_custom_authenticator():
    class Fixed:
        def client_id_for(self, token):
            return "x" if token == "oidc-jwt" else None
    r = ClientRegistry([Client(id="x", purposes=frozenset(), allow=frozenset())], authenticator=Fixed())
    assert r.authenticate("oidc-jwt").id == "x"


def test_invalid_min_assurance(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("clients:\n  - {id: a, purposes: [p], allow: [], min_assurance: A0}\n")
    with pytest.raises(ValueError):
        load_registry(f)


def test_email_setting(tmp_path, reg):
    assert reg.get("ci-notifier").email is False  # off unless set
    f = tmp_path / "c.yaml"
    f.write_text("clients:\n  - {id: a, purposes: [p], allow: [], email: true}\n")
    assert load_registry(f).get("a").email is True
    f.write_text("clients:\n  - {id: a, purposes: [p], allow: [], email: 'yes'}\n")
    with pytest.raises(ValueError, match="email must be true or false"):
        load_registry(f)


def test_get_set_registry():
    custom = ClientRegistry([])
    set_registry(custom)
    try:
        assert get_registry() is custom
    finally:
        set_registry(None)
    assert get_registry().get("ci-notifier") is not None


def test_effective_floor():
    c = Client(id="c", purposes=frozenset(), allow=frozenset(), min_assurance="A2")
    assert effective_floor(c, None) == "A2"
    assert effective_floor(c, "A1") == "A2"
    assert effective_floor(c, "A3") == "A3"


def test_parse_ref():
    assert str(parse_ref("github:12345")) == "github:acme:12345"
    assert str(parse_ref("slack:U0XYZ")) == "slack:T0ACME:U0XYZ"
    assert str(parse_ref("github:other:1")) == "github:other:1"
    for bad in ["github", "x:y:z:w", "jira:1", "GitHub:acme:1", "github:acme:", "github:a b:1"]:
        with pytest.raises(ValueError):
            parse_ref(bad)


def test_limiter_window_and_retry_after():
    clock = FakeClock()
    lim = SlidingWindowLimiter(clock=clock)
    assert lim.acquire("c", 3) == (True, 0)
    clock.t += 10
    assert lim.acquire("c", 3, cost=2) == (True, 0)
    ok, retry = lim.acquire("c", 3)
    assert not ok and retry == 50  # first hit expires at t0+60
    clock.t += 50
    assert lim.acquire("c", 3)[0]
    assert lim.acquire("other", 3)[0]  # per-client


def test_limiter_all_or_nothing():
    clock = FakeClock()
    lim = SlidingWindowLimiter(clock=clock)
    assert lim.acquire("c", 5, cost=4)[0]
    assert not lim.acquire("c", 5, cost=2)[0]
    assert lim.acquire("c", 5, cost=1)[0]  # failed batch reserved nothing
    assert lim.acquire("c", 5, cost=6) == (False, 60)


def test_limiter_thread_safe():
    lim = SlidingWindowLimiter(clock=FakeClock())
    allowed = []

    def worker():
        for _ in range(100):
            allowed.append(lim.acquire("c", 250)[0])

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(allowed) == 250
