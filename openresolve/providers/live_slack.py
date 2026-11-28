"""Live Slack provider: pages ``users.list`` (bot token scopes ``users:read`` + ``users:read.email``).

Email trust: Slack lets people edit their own profile email unless the workspace is provisioned and
locked by the IdP (SAML SSO + SCIM). ``verified_email`` feeds the A3 email rule, so it is only
A3-trustworthy when Slack is provisioned from the IdP; do not enable this provider in live mode for a
workspace where members can change their own email. Even then we only pass the email through for full
members of *this* team:

- guests (``is_restricted`` / ``is_ultra_restricted``) are often invited by email outside the IdP, and
- ``is_stranger`` users or users whose ``team_id`` is another team (Slack Connect, Enterprise Grid) have
  emails managed by some other organisation,

so those accounts are kept (they show up in the unmapped queue) but with ``verified_email=None``.

``external_id`` is the Slack user ``id`` (immutable). ``deleted`` users are reported as deleted (their
links are revoked); ``is_bot`` users and ``USLACKBOT`` are bots.
"""
import time
from collections.abc import Callable

import httpx

from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.http import ProviderError, json_body, make_client, request

PAGE_LIMIT = 200
MAX_PAGES = 10_000


class SlackProvider:
    name = "slack"

    def __init__(self, team_id: str, token: str, api_url: str = "https://slack.com/api",
                 client: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep):
        self.tenant = team_id
        self.team_id = team_id
        self._token = token
        self.api_url = api_url.rstrip("/")
        self._client = make_client(client)
        self._sleep = sleep

    def _page(self, cursor: str | None) -> dict:
        params = {"limit": PAGE_LIMIT, "team_id": self.team_id}
        if cursor:
            params["cursor"] = cursor
        resp = request(self._client, "GET", f"{self.api_url}/users.list", provider="slack", sleep=self._sleep,
                       params=params, headers={"Authorization": f"Bearer {self._token}"})
        body = json_body(resp, provider="slack")
        if not body.get("ok"):
            raise ProviderError(f"slack: users.list error: {body.get('error', 'unknown_error')}")
        return body

    def _record(self, u: dict) -> ProviderAccountRecord:
        profile = u.get("profile") or {}
        foreign = bool(u.get("is_stranger")) or (u.get("team_id") not in (None, "", self.team_id))
        guest = bool(u.get("is_restricted") or u.get("is_ultra_restricted"))
        email = None if (foreign or guest) else (profile.get("email") or None)
        return ProviderAccountRecord(
            provider="slack", tenant=self.tenant, external_id=u["id"], handle=u.get("name") or u["id"],
            display_name=profile.get("real_name") or u.get("real_name") or "",
            verified_email=email, is_bot=bool(u.get("is_bot")) or u["id"] == "USLACKBOT",
            deleted=bool(u.get("deleted")))

    def list_accounts(self) -> list[ProviderAccountRecord]:
        out, seen, cursor = [], set(), None
        for _ in range(MAX_PAGES):
            body = self._page(cursor)
            if not isinstance(body.get("members"), list):  # a page without members must not read as "no users"
                raise ProviderError("slack: users.list response has no members list")
            try:
                for u in body["members"]:
                    if u["id"] not in seen:
                        seen.add(u["id"])
                        out.append(self._record(u))
            except (KeyError, TypeError) as e:
                raise ProviderError(f"slack: unexpected users.list shape ({e!r})") from e
            cursor = (body.get("response_metadata") or {}).get("next_cursor") or None
            if not cursor:
                return out
        raise ProviderError("slack: pagination did not terminate")
