"""Database-backed shared state: single-use flow values, server-side sessions, quota counters, pruning,
and two app instances (separate engines) sharing one database."""
import re
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from openresolve.auth import oidc
from openresolve.config import settings
from openresolve.db import get_db, init_db, make_engine
from openresolve.models import Identity, QuotaWindow, UsedFlow, WebSession
from openresolve.services import lifecycle, quotas, shared_state
from openresolve.ui.routes import flow_cookie_name
from tests.fakes_oidc import FakeIdP, mock_client


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name, value in {"oidc_issuer": "", "oidc_client_id": "", "dev_mode": True, "github_oauth_client_id": "",
                        "admin_group": "", "admins": [], "admin_token_login": False}.items():
        monkeypatch.setattr(settings, name, value)
    oidc.clear_caches()
    yield
    oidc.clear_caches()


def mk(db, subject, given):
    p = lifecycle.upsert_person_from_scim(db, {"externalId": subject, "name": {"givenName": given,
                                                                                "familyName": "X"}})
    db.commit()
    return p


def dev_login(client, person):
    token = re.search(r'name="token" value="([^"]+)"', client.get("/me/login").text).group(1)
    r = client.post("/me/dev-login", data={"person_id": person.person_id, "token": token}, follow_redirects=False)
    assert r.status_code == 303


def csrf_me(client) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', client.get("/me").text).group(1)


# --------------------------------------------------------------------------- flow values
def test_flow_value_is_single_use(db):
    exp = time.time() + 600
    assert shared_state.consume_flow(db, "login", "abc", exp) is True
    assert shared_state.consume_flow(db, "login", "abc", exp) is False  # duplicate key = replay
    assert shared_state.consume_flow(db, "login", "", exp) is False
    assert shared_state.consume_flow(db, "link", "abc", exp) is True  # kinds do not mix
    # Only a hash of the value is stored, and it is kept past the value's own expiry.
    assert db.scalar(select(func.count()).select_from(UsedFlow).where(UsedFlow.key_hash == "abc")) == 0
    row = db.scalars(select(UsedFlow).where(UsedFlow.kind == "login")).one()
    keep = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
    assert keep.timestamp() >= exp + shared_state.FLOW_KEEP_EXTRA_SECONDS - 1


def test_login_pages_write_nothing_for_anonymous_hits(client, db, monkeypatch):
    """Starting a sign-in (person or admin) must not write: only the callback's consume does."""
    from tests.fakes_oidc import FakeIdP, mock_client
    idp = FakeIdP("https://idp.test", client_id="dir-client")
    http = mock_client(idp)
    client.app.dependency_overrides[oidc.http_client] = lambda: http
    for name, value in {"oidc_issuer": "https://idp.test", "oidc_client_id": "dir-client",
                        "admin_group": "admins"}.items():
        monkeypatch.setattr(settings, name, value)
    tables = (UsedFlow, WebSession)
    for _ in range(5):
        assert client.get("/me/login", follow_redirects=False).status_code == 303
        assert client.get("/admin/login?sso=1", follow_redirects=False).status_code == 303
    assert all(db.scalar(select(func.count()).select_from(t)) == 0 for t in tables)
    # The callback is the one write, and a replay of it fails.
    r = client.get("/me/login", follow_redirects=False)
    q = idp.approve(r.headers["location"], code="c1", sub="nobody")
    assert client.get("/me/callback", params={"code": "c1", "state": q["state"]}).status_code == 403
    assert db.scalar(select(func.count()).select_from(UsedFlow)) == 1
    client.app.dependency_overrides.clear()


def test_prune_counts_as_done_only_after_commit(db, monkeypatch):
    monkeypatch.setattr(shared_state, "_last_prune", 0.0)
    monkeypatch.setattr(shared_state.time, "monotonic", lambda: 10_000.0)
    assert shared_state.maybe_prune(db) is True
    db.rollback()  # the prune's transaction did not commit
    assert shared_state.prune_due() is True
    assert shared_state.maybe_prune(db) is True
    shared_state._commit(db, True)
    assert shared_state.prune_due() is False


# --------------------------------------------------------------------------- sessions
def test_person_logout_revokes_server_side(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    stolen = client.cookies.get("openresolve_person")
    assert client.post("/me/logout", data={"csrf": csrf_me(client)}).status_code == 200
    replay = TestClient(client.app)
    replay.cookies.set("openresolve_person", stolen, path="/me")
    assert replay.get("/me", follow_redirects=False).status_code == 303
    db.expire_all()
    row = db.scalars(select(WebSession).where(WebSession.kind == "person")).one()
    assert row.subject == a.person_id and row.revoked_at is not None


def test_admin_logout_revokes_server_side(client, db):
    assert client.post("/admin/login", data={"token": "dev-admin-token"}, follow_redirects=False).status_code == 303
    stolen = client.cookies.get("openresolve_admin")
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/admin").text).group(1)
    assert client.post("/admin/logout", data={"csrf": csrf}).status_code == 200
    replay = TestClient(client.app)
    replay.cookies.set("openresolve_admin", stolen, path="/admin")
    assert replay.get("/admin", follow_redirects=False).status_code == 303


def test_admin_token_rotation_still_revokes_token_sessions(client, monkeypatch):
    assert client.post("/admin/login", data={"token": "dev-admin-token"}, follow_redirects=False).status_code == 303
    assert client.get("/admin", follow_redirects=False).status_code == 200
    monkeypatch.setattr(settings, "admin_token", "rotated")
    assert client.get("/admin", follow_redirects=False).status_code == 303


def test_session_cookie_holds_only_a_signed_id(client, db):
    a = mk(db, "a", "Alice")
    dev_login(client, a)
    from openresolve.auth.session import unsign
    assert set(unsign("session", client.cookies.get("openresolve_person"))) == {"sid", "exp"}
    # A validly signed cookie naming no stored session is refused.
    from openresolve.auth.session import sign
    client.cookies.set("openresolve_person", sign("session", {"sid": "made-up"}, 3600), path="/me")
    assert client.get("/me", follow_redirects=False).status_code == 303


# --------------------------------------------------------------------------- quotas
class Clock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t


def test_default_limiter_is_the_database():
    # Other test modules swap in the in-memory limiter, so check a fresh interpreter.
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-c", "from openresolve.services.quotas import get_limiter; "
                          "print(type(get_limiter()).__name__)"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "DatabaseLimiter"


def test_db_limiter_window_and_retry_after(db):
    clock = Clock(1_000_040.0)  # 20 s into a minute window
    lim = quotas.DatabaseLimiter(clock=clock)
    assert [lim.acquire("c", 3)[0] for _ in range(3)] == [True, True, True]
    ok, retry = lim.acquire("c", 3)
    # Full now; in the next minute this one still weighs fully at first, so wait until 1/3 of it slides out.
    assert not ok and retry == 60
    assert lim.acquire("other", 3) == (True, 0)  # per client
    clock.t += 40  # next window starts: the previous 3 still count fully
    assert lim.acquire("c", 3)[0] is False
    clock.t += 20  # 20 s in: previous minute weighs 2/3 -> 2 units
    assert lim.acquire("c", 3) == (True, 0)
    assert lim.acquire("c", 3)[0] is False


def test_db_limiter_is_a_sliding_window_no_double_burst(db):
    """A fixed window would let 20 through around a boundary; the sliding estimate allows about 10."""
    clock = Clock(5_000_095.0)  # 55 s into a window (5_000_040 is a window start)
    lim = quotas.DatabaseLimiter(clock=clock)
    assert sum(lim.acquire("c", 10)[0] for _ in range(10)) == 10
    clock.t += 10  # 5 s into the next window: previous 10 weigh 55/60 -> 9
    assert sum(lim.acquire("c", 10)[0] for _ in range(10)) == 1
    clock.t += 25  # 30 s in: previous weighs 5
    ok, retry = lim.acquire("c", 10, cost=5)
    assert ok is False and retry == 6  # at 36 s the previous weighs 4: 4 + 1 + 5 <= 10
    clock.t += 6
    assert lim.acquire("c", 10, cost=5) == (True, 0)


def test_db_limiter_prunes_by_its_own_clock(db):
    """Windows are pruned relative to the limiter's clock, never by wall time."""
    clock = Clock(100_020.0)  # far in the past by wall time
    lim = quotas.DatabaseLimiter(clock=clock)
    assert lim.acquire("c", 5) == (True, 0)
    # Other writers' prunes (wall clock) leave quota windows alone.
    assert shared_state.maybe_prune(db, force=True)
    db.commit()
    assert db.scalar(select(func.count()).select_from(QuotaWindow)) == 1
    clock.t += 180  # two windows later: the old window is pruned on this acquire
    lim._last_prune = float("-inf")
    assert lim.acquire("c", 5) == (True, 0)
    starts = db.scalars(select(QuotaWindow.window_start)).all()
    assert starts == [int(clock.t // 60 * 60)]


def test_db_limiter_all_or_nothing(db):
    lim = quotas.DatabaseLimiter(clock=Clock(2_000_000.0))
    assert lim.acquire("c", 5, cost=4) == (True, 0)
    assert lim.acquire("c", 5, cost=2)[0] is False  # would exceed: nothing taken
    assert lim.acquire("c", 5, cost=1) == (True, 0)
    assert lim.acquire("c", 5, cost=6) == (False, 60)
    n = db.scalar(select(QuotaWindow.n).where(QuotaWindow.client_id == "c"))
    assert n == 5


def test_resolve_uses_the_db_limiter(client, monkeypatch):
    monkeypatch.setattr(quotas, "_limiter", quotas.DatabaseLimiter())
    from tests.conftest import CVE
    body = {"from": "github:1", "to": "slack", "purpose": "vuln-owner-lookup"}
    codes = [client.post("/v1/resolve", headers=CVE, json=body).status_code for _ in range(61)]
    assert codes.count(429) >= 1 and codes[0] != 429
    r = client.post("/v1/resolve", headers=CVE, json=body)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1


# --------------------------------------------------------------------------- pruning
def test_prune_removes_expired_rows(db):
    old = datetime.now(UTC) - timedelta(hours=1)
    db.add(UsedFlow(key_hash="h1", kind="login", expires_at=old))
    db.add(WebSession(id_hash="h2", kind="person", subject="p", data={}, expires_at=old))
    db.commit()
    assert shared_state.maybe_prune(db, force=True)
    db.commit()
    assert db.get(UsedFlow, "h1") is None and db.get(WebSession, "h2") is None


# --------------------------------------------------------------------------- two instances, one database
@pytest.fixture
def shared_db(tmp_path):
    url = f"sqlite:///{tmp_path / 'shared.db'}"
    e1, e2 = make_engine(url), make_engine(url)
    init_db(e1)
    yield e1, e2
    e1.dispose()
    e2.dispose()


def instance(engine):
    from openresolve.main import create_app
    app = create_app(init=False)
    maker = sessionmaker(bind=engine, expire_on_commit=False)

    def _db():
        s = maker()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _db
    return TestClient(app)


def test_two_instances_share_sessions_and_single_use_state(shared_db):
    e1, e2 = shared_db
    app1, app2 = instance(e1), instance(e2)
    s = sessionmaker(bind=e1)()
    a = mk(s, "a", "Alice")
    dev_login(app1, a)
    # The session made on instance 1 works on instance 2.
    app2.cookies.update(app1.cookies)
    assert app2.get("/me").status_code == 200

    r = app1.get("/me/link/github/start")
    state = re.search(r'name="state" value="([^"]+)"', r.text).group(1)
    flow_cookie = app1.cookies.get("openresolve_link")
    # Finish on instance 2 ...
    app2.cookies.set("openresolve_link", flow_cookie, path="/me/link")
    ok = app2.get("/me/link/github/callback", params={"state": state, "dev_id": "5"}, follow_redirects=False)
    assert ok.status_code == 303
    # ... and a replay on instance 1 fails.
    app1.cookies.set("openresolve_link", flow_cookie, path="/me/link")
    replay = app1.get("/me/link/github/callback", params={"state": state, "dev_id": "6"})
    assert replay.status_code == 400 and "already used" in replay.text
    s.expire_all()
    assert [i.external_id for i in s.query(Identity).filter_by(person_id=a.person_id, revoked_at=None)] == ["5"]

    # Logout on instance 2 ends the session on instance 1 too.
    assert app2.post("/me/logout", data={"csrf": csrf_me(app2)}).status_code == 200
    assert app1.get("/me", follow_redirects=False).status_code == 303
    s.close()


def test_two_instances_share_admin_sso_state(shared_db, monkeypatch):
    e1, e2 = shared_db
    for name, value in {"oidc_issuer": "https://idp.test", "oidc_client_id": "dir-client",
                        "admin_group": "admins"}.items():
        monkeypatch.setattr(settings, name, value)
    idp = FakeIdP("https://idp.test", client_id="dir-client")
    http = mock_client(idp)
    app1, app2 = instance(e1), instance(e2)
    for c in (app1, app2):
        c.app.dependency_overrides[oidc.http_client] = lambda: http
    r = app1.get("/admin/login?sso=1", follow_redirects=False)
    q = idp.approve(r.headers["location"], code="c1", groups=["admins"])
    name = flow_cookie_name(q["state"])
    flow = app1.cookies.get(name)
    assert flow
    app2.cookies.set(name, flow, path="/admin/callback")
    assert app2.get("/admin/callback", params={"code": "c1", "state": q["state"]}).status_code == 200
    idp.approve(r.headers["location"], code="c1", groups=["admins"])
    replay = app1.get("/admin/callback", params={"code": "c1", "state": q["state"]})
    assert replay.status_code == 400 and "already used" in replay.text


def test_two_instances_share_quota(shared_db):
    e1, e2 = shared_db
    clock = Clock(3_000_010.0)
    l1, l2 = quotas.DatabaseLimiter(e1, clock=clock), quotas.DatabaseLimiter(e2, clock=clock)
    results = [(l1 if i % 2 else l2).acquire("c", 5)[0] for i in range(8)]
    assert results.count(True) == 5 and results[:5] == [True] * 5
    assert l1.acquire("c", 5)[0] is False and l2.acquire("c", 5)[0] is False


def test_concurrent_replicas_never_exceed_quota(shared_db):
    e1, e2 = shared_db
    clock = Clock(4_000_010.0)
    limiters = [quotas.DatabaseLimiter(e, clock=clock) for e in (e1, e2)]
    wins: list[bool] = []
    lock = threading.Lock()

    def worker(lim):
        for _ in range(15):
            ok = lim.acquire("c", 20)[0]
            with lock:
                wins.append(ok)

    threads = [threading.Thread(target=worker, args=(limiters[i % 2],)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 60 and wins.count(True) == 20


def test_admin_sessions_can_be_revoked_by_api(client, db):
    from tests.conftest import ADMIN
    a, b = TestClient(client.app), TestClient(client.app)
    for c in (a, b):
        assert c.post("/admin/login", data={"token": "dev-admin-token"}, follow_redirects=False).status_code == 303
    # Revoke by actor: token sessions act as admin:token.
    r = client.post("/admin/api/sessions/revoke", headers=ADMIN, json={"actor": "admin:other"})
    assert r.json() == {"revoked": 0}
    assert a.get("/admin", follow_redirects=False).status_code == 200
    r = client.post("/admin/api/sessions/revoke", headers=ADMIN, json={})
    assert r.status_code == 200 and r.json() == {"revoked": 2}
    assert a.get("/admin", follow_redirects=False).status_code == 303
    assert b.get("/admin", follow_redirects=False).status_code == 303


def test_parallel_consume_across_replicas_wins_once(shared_db):
    e1, e2 = shared_db
    makers = [sessionmaker(bind=e) for e in (e1, e2)]
    wins: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(6)

    def worker(i):
        s = makers[i % 2]()
        barrier.wait()
        ok = shared_state.consume_flow(s, "login", "same-state", time.time() + 600)
        with lock:
            wins.append(ok)
        s.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(wins) == [False] * 5 + [True]
