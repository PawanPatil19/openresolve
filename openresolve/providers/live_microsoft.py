"""Live Microsoft Entra ID provider: Microsoft Graph ``/users`` with app-only (client credentials) auth.

Token: ``POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`` with
``scope=https://graph.microsoft.com/.default``; cached until shortly before ``expires_in``. The app
registration needs the **User.Read.All application permission** with admin consent.

Mapping: provider ``microsoft``, tenant = Entra tenant id, ``external_id`` = user ``id`` (the object id,
equal to the OIDC ``oid`` claim; note the OIDC ``sub`` is pairwise per app and is *not* this id), handle =
``userPrincipalName``, ``verified_email`` = ``mail`` only for ``userType == "Member"`` whose UPN is not an
external (``#EXT#``) one. A guest's or B2B external member's ``mail`` comes from their home organisation /
invitation and is not authoritative here.

``accountEnabled == false`` (blocked sign-in) is kept as a normal account, like Google suspension: only
absence from the listing (deleted user) means deleted.
"""
import time
from collections.abc import Callable

import httpx

from openresolve.providers.base import ProviderAccountRecord
from openresolve.providers.http import (
    ProviderError,
    json_body,
    make_client,
    request,
    same_origin,
)

LOGIN_URL = "https://login.microsoftonline.com"
SCOPE = "https://graph.microsoft.com/.default"
SELECT = "id,userPrincipalName,mail,displayName,accountEnabled,userType"
EXPIRY_SKEW = 60  # refresh this many seconds before the token actually expires
MAX_PAGES = 10_000


class MicrosoftEntraProvider:
    name = "microsoft"

    def __init__(self, tenant_id: str, client_id: str, client_secret: str,
                 graph_url: str = "https://graph.microsoft.com/v1.0", client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 login_url: str = LOGIN_URL):
        self.tenant = tenant_id
        self.tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self.graph_url = graph_url.rstrip("/")
        self.token_url = f"{login_url.rstrip('/')}/{tenant_id}/oauth2/v2.0/token"
        self._client = make_client(client)
        self._sleep = sleep
        self._clock = clock
        self._token: str | None = None
        self._token_expires = 0.0

    def _access_token(self) -> str:
        if self._token and self._clock() < self._token_expires:
            return self._token
        resp = request(self._client, "POST", self.token_url, provider="microsoft", sleep=self._sleep,
                       data={"grant_type": "client_credentials", "client_id": self._client_id,
                             "client_secret": self._client_secret, "scope": SCOPE})
        body = json_body(resp, provider="microsoft")
        token = body.get("access_token")
        if not token:
            raise ProviderError(f"microsoft: token endpoint returned no access_token ({body.get('error')})")
        try:
            ttl = float(body.get("expires_in", 3599))
        except (TypeError, ValueError):
            ttl = 3599.0
        self._token, self._token_expires = token, self._clock() + max(0.0, ttl - EXPIRY_SKEW)
        return token

    def _get(self, url: str, params: dict | None) -> dict:
        for attempt in range(2):
            try:
                resp = request(self._client, "GET", url, provider="microsoft", sleep=self._sleep, params=params,
                               headers={"Authorization": f"Bearer {self._access_token()}"})
            except ProviderError as e:
                # A revoked/rotated token can 401 before its expiry: drop the cache and retry once.
                if attempt == 0 and e.status == 401:
                    self._token = None
                    continue
                raise
            return json_body(resp, provider="microsoft")
        raise ProviderError("microsoft: unauthorized")  # pragma: no cover

    def list_accounts(self) -> list[ProviderAccountRecord]:
        out, seen = [], set()
        url: str = f"{self.graph_url}/users"
        params: dict | None = {"$select": SELECT, "$top": 999}
        for _ in range(MAX_PAGES):
            body = self._get(url, params)
            if not isinstance(body.get("value"), list):  # Graph always sends "value"; {} would read as "no users"
                raise ProviderError("microsoft: /users response has no value list")
            try:
                for u in body["value"]:
                    ext = str(u["id"])
                    if ext in seen:
                        continue
                    seen.add(ext)
                    upn = u.get("userPrincipalName") or ext
                    # B2B accounts can be flipped to userType "Member" but keep their home-org mail;
                    # the "#EXT#" UPN marks them as external either way.
                    member = (u.get("userType") or "Member") == "Member" and "#EXT#" not in upn.upper()
                    out.append(ProviderAccountRecord(
                        provider="microsoft", tenant=self.tenant, external_id=ext, handle=upn,
                        display_name=u.get("displayName") or "",
                        verified_email=(u.get("mail") or None) if member else None))
            except (KeyError, TypeError) as e:
                raise ProviderError(f"microsoft: unexpected /users shape ({e!r})") from e
            next_link = body.get("@odata.nextLink")  # nextLink already carries $select/$skiptoken
            if not next_link:
                return out
            if not same_origin(next_link, self.graph_url):
                raise ProviderError("microsoft: @odata.nextLink points outside the Graph endpoint")
            url, params = next_link, None
        raise ProviderError("microsoft: pagination did not terminate")
