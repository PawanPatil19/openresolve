"""In-memory Microsoft Entra provider seeded from ``fixtures.json`` (stand-in for ``live_microsoft``).

Rows mirror the Graph mapping: object ``id`` -> external_id, ``userPrincipalName`` -> handle, ``mail`` ->
verified_email for members only (guests and mailbox-less users carry none).
"""
from openresolve.config import settings
from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.fixtures import load_fixture


class MockMicrosoftProvider:
    name = "microsoft"

    def __init__(self, accounts: list[dict] | None = None, tenant: str | None = None):
        self.tenant = tenant or settings.microsoft_tenant
        rows = accounts if accounts is not None else load_fixture()["microsoft"]
        self._accounts = [ProviderAccountRecord(provider="microsoft", tenant=self.tenant, **row) for row in rows]

    def list_accounts(self) -> list[ProviderAccountRecord]:
        return list(self._accounts)
