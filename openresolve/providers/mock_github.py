"""In-memory GitHub provider seeded from ``fixtures.json``.

A real client implements the same ``Provider`` protocol:
- members: GraphQL ``organization(login:) { membersWithRole { nodes { databaseId login name } } }``
- SAML links: GraphQL ``organization(login:) { samlIdentityProvider { externalIdentities(first: 100) {
  nodes { samlIdentity { nameId } user { databaseId login } } } } }`` -> ``saml_name_id``.
GitHub never exposes a verified email here, so ``verified_email`` stays None.
"""
from openresolve.config import settings
from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.fixtures import load_fixture


class MockGitHubProvider:
    name = "github"

    def __init__(self, accounts: list[dict] | None = None, tenant: str | None = None):
        self.tenant = tenant or settings.github_tenant
        rows = accounts if accounts is not None else load_fixture()["github"]
        self._accounts = [ProviderAccountRecord(provider="github", tenant=self.tenant, **row) for row in rows]

    def list_accounts(self) -> list[ProviderAccountRecord]:
        return list(self._accounts)
