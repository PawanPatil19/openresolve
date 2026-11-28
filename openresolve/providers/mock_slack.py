"""In-memory Slack provider seeded from ``fixtures.json``.

A real client implements the same ``Provider`` protocol by paging ``users.list`` (scope ``users:read`` +
``users:read.email``): ``id`` -> external_id, ``name`` -> handle, ``profile.email`` -> verified_email
(trusted for A3 only with ``OPENRESOLVE_SLACK_EMAILS_FROM_IDP=1``), ``is_bot``, ``deleted``.
"""
from openresolve.config import settings
from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.fixtures import load_fixture


class MockSlackProvider:
    name = "slack"

    def __init__(self, accounts: list[dict] | None = None, tenant: str | None = None):
        self.tenant = tenant or settings.slack_tenant
        rows = accounts if accounts is not None else load_fixture()["slack"]
        self._accounts = [ProviderAccountRecord(provider="slack", tenant=self.tenant, **row) for row in rows]

    def list_accounts(self) -> list[ProviderAccountRecord]:
        return list(self._accounts)
