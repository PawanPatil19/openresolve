"""Live Google Workspace provider: Admin SDK Directory API ``users.list``.

``GET https://admin.googleapis.com/admin/directory/v1/users?customer=my_customer&maxResults=500&pageToken=...``

Auth: a bearer access token (``OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN``). In production it is minted from a
service account with domain-wide delegation, impersonating a Workspace admin, with the single scope
``https://www.googleapis.com/auth/admin.directory.user.readonly``; this client just takes the token.

Mapping: provider ``google``, tenant = the Workspace primary domain, ``external_id`` = user ``id`` (the
immutable Google account id, equal to the OIDC ``sub`` from accounts.google.com), handle =
``primaryEmail``, ``verified_email`` = ``primaryEmail`` (directory-managed by the Workspace admin, so it
is authoritative for this tenant).

Deletion decision: only *absence* from the listing means deleted (Google removes deleted users from
``users.list``). ``suspended`` and ``archived`` users are still the same person's account and are
reversible states, so they are kept as normal, non-deleted accounts: revoking their links would force a
re-link when the admin un-suspends. Person-level access is governed by the IdP person status, which
already makes suspended/deprovisioned people unresolvable.
"""
import time
from collections.abc import Callable

import httpx

from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.http import ProviderError, json_body, make_client, request

DIRECTORY_URL = "https://admin.googleapis.com/admin/directory/v1/users"
MAX_PAGES = 10_000


class GoogleWorkspaceProvider:
    name = "google"

    def __init__(self, domain: str, token: str, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep, directory_url: str = DIRECTORY_URL):
        self.tenant = domain
        self.domain = domain
        self._token = token
        self.url = directory_url
        self._client = make_client(client)
        self._sleep = sleep

    def list_accounts(self) -> list[ProviderAccountRecord]:
        out, seen, token = [], set(), None
        for _ in range(MAX_PAGES):
            params = {"customer": "my_customer", "maxResults": 500}
            if token:
                params["pageToken"] = token
            resp = request(self._client, "GET", self.url, provider="google", sleep=self._sleep, params=params,
                           headers={"Authorization": f"Bearer {self._token}"})
            body = json_body(resp, provider="google")
            # Google omits "users" on an empty page, but a domain always has at least its admin: an empty
            # first page is a broken response, not "everyone was deleted".
            if token is None and not body.get("users"):
                raise ProviderError("google: users.list returned no users")
            try:
                for u in body.get("users") or []:
                    ext = str(u["id"])
                    if ext in seen:
                        continue
                    seen.add(ext)
                    email = u.get("primaryEmail") or None
                    out.append(ProviderAccountRecord(
                        provider="google", tenant=self.tenant, external_id=ext, handle=email or ext,
                        display_name=(u.get("name") or {}).get("fullName") or "", verified_email=email))
            except (KeyError, TypeError) as e:
                raise ProviderError(f"google: unexpected users.list shape ({e!r})") from e
            token = body.get("nextPageToken") or None
            if not token:
                return out
        raise ProviderError("google: pagination did not terminate")
