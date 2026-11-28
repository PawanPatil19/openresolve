"""Live GitHub organization provider (GraphQL v4).

- Members: ``organization(login) { membersWithRole(first: 100, after: $cursor) { nodes { databaseId login name } } }``
- SAML:    ``organization(login) { samlIdentityProvider { externalIdentities(first: 100, after: $cursor) {
  nodes { samlIdentity { nameId } user { databaseId login } } } } }``. ``samlIdentityProvider`` is null when
  the org has no org-level SAML SSO; that simply means no ``saml_name_id`` (no A3 via SAML), not an error.

``external_id`` is the numeric ``databaseId`` as a string: it is immutable, whereas logins are renamed
and emails are not exposed by this API. Token: a classic PAT/OAuth token with ``read:org`` (``admin:org``
is required to read SAML external identities), or a GitHub App installation token with Members: read.

GitHub Enterprise Server: pass ``api_url="https://ghe.example.com/api/v3"`` (or ``.../api``); GraphQL is
served at ``https://ghe.example.com/api/graphql``.
"""
import time
from collections.abc import Callable

import httpx

from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.http import ProviderError, json_body, make_client, request

MEMBERS_QUERY = """
query($org: String!, $cursor: String) {
  organization(login: $org) {
    membersWithRole(first: 100, after: $cursor) {
      nodes { __typename databaseId login name }
      pageInfo { hasNextPage endCursor }
    }
  }
}"""

SAML_QUERY = """
query($org: String!, $cursor: String) {
  organization(login: $org) {
    samlIdentityProvider {
      externalIdentities(first: 100, after: $cursor) {
        nodes { samlIdentity { nameId } user { databaseId login } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}"""

MAX_PAGES = 10_000  # loop guard against a server that never stops paginating


def graphql_url(api_url: str) -> str:
    """``https://api.github.com`` -> ``.../graphql``; GHES ``https://h/api/v3`` or ``https://h/api`` -> ``https://h/api/graphql``."""
    base = api_url.rstrip("/")
    base = base.removesuffix("/v3")
    return f"{base}/graphql"


def _is_bot(node: dict) -> bool:
    login = node.get("login") or ""
    return node.get("__typename") == "Bot" or login.lower().endswith("[bot]")


class GitHubProvider:
    name = "github"

    def __init__(self, org: str, token: str, api_url: str = "https://api.github.com",
                 client: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep):
        self.tenant = org
        self.org = org
        self._token = token
        self.url = graphql_url(api_url)
        self._client = make_client(client)
        self._sleep = sleep

    def _query(self, query: str, cursor: str | None) -> dict:
        resp = request(self._client, "POST", self.url, provider="github", sleep=self._sleep,
                       headers={"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json"},
                       json={"query": query, "variables": {"org": self.org, "cursor": cursor}})
        body = json_body(resp, provider="github")
        if body.get("errors"):
            msgs = "; ".join(str(e.get("message", e)) for e in body["errors"] if isinstance(e, dict))
            raise ProviderError(f"github: GraphQL errors: {msgs or body['errors']}")
        org = (body.get("data") or {}).get("organization")
        if org is None:
            raise ProviderError(f"github: organization {self.org!r} not found or not visible to the token")
        return org

    def _paginate(self, query: str, connection: Callable[[dict], dict | None]) -> list[dict]:
        nodes: list[dict] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            conn = connection(self._query(query, cursor))
            if conn is None:
                return nodes
            nodes += [n for n in conn.get("nodes") or [] if n]
            page = conn.get("pageInfo") or {}
            if not page.get("hasNextPage"):
                return nodes
            cursor = page.get("endCursor")
            if not cursor:
                raise ProviderError("github: hasNextPage without endCursor")
        raise ProviderError("github: pagination did not terminate")

    @staticmethod
    def _members_connection(org: dict) -> dict:
        conn = org.get("membersWithRole")
        if not isinstance(conn, dict):  # null would otherwise read as "the org has no members"
            raise ProviderError("github: membersWithRole missing from response")
        return conn

    def list_accounts(self) -> list[ProviderAccountRecord]:
        members = self._paginate(MEMBERS_QUERY, self._members_connection)
        saml = self._paginate(SAML_QUERY,
                              lambda org: (org.get("samlIdentityProvider") or {}).get("externalIdentities"))
        try:
            name_ids = {str(n["user"]["databaseId"]): n["samlIdentity"]["nameId"]
                        for n in saml if n.get("user") and n.get("samlIdentity") and n["samlIdentity"].get("nameId")}
            out, seen = [], set()
            for m in members:
                if m["databaseId"] is None:
                    continue
                ext = str(m["databaseId"])
                if ext in seen:
                    continue
                seen.add(ext)
                out.append(ProviderAccountRecord(provider="github", tenant=self.tenant, external_id=ext,
                                                 handle=m["login"], display_name=m.get("name") or "",
                                                 saml_name_id=name_ids.get(ext), is_bot=_is_bot(m)))
        except (KeyError, TypeError) as e:
            raise ProviderError(f"github: unexpected response shape ({e!r})") from e
        return out
