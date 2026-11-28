import os

os.environ["OPENRESOLVE_DATABASE_URL"] = "sqlite://"  # in-memory, before app imports
os.environ.setdefault("OPENRESOLVE_DEV_MODE", "1")  # tests use the demo registry and dev secrets

import pytest
from fastapi.testclient import TestClient

from openresolve.config import settings
from openresolve.db import Base, SessionLocal, engine, init_db


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    monkeypatch.setattr(settings, "events_settle_seconds", 0)  # serve outbox rows at once in tests
    Base.metadata.drop_all(engine)
    init_db()
    yield


@pytest.fixture
def db():
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture
def client():
    from openresolve.main import create_app
    with TestClient(create_app()) as c:
        yield c


ADMIN = {"Authorization": "Bearer dev-admin-token"}
SCIM = {"Authorization": "Bearer dev-scim-token"}
CI = {"Authorization": "Bearer dev-ci-notifier-token"}
CVE = {"Authorization": "Bearer dev-cve-agent-token"}
