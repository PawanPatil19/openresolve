"""In-memory Google Workspace provider seeded from ``fixtures.json`` (stand-in for ``live_google``).

Rows mirror what the Directory API mapping produces: ``id`` -> external_id, ``primaryEmail`` -> handle and
verified_email (directory-managed), ``name.fullName`` -> display_name.
"""
from openresolve.config import settings
from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.fixtures import load_fixture


class MockGoogleProvider:
    name = "google"

    def __init__(self, accounts: list[dict] | None = None, tenant: str | None = None):
        self.tenant = tenant or settings.google_tenant
        rows = accounts if accounts is not None else load_fixture()["google"]
        self._accounts = [ProviderAccountRecord(provider="google", tenant=self.tenant, **row) for row in rows]

    def list_accounts(self) -> list[ProviderAccountRecord]:
        return list(self._accounts)
