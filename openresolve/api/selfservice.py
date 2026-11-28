"""Self-service A2 linking behind the person session: GitHub, Google (Workspace or Gmail), Microsoft
(Entra work accounts or personal Outlook / M365).

``GET /me/link/{provider}/start`` -> provider authorize URL; ``GET /me/link/{provider}/callback`` ->
code exchange -> immutable account id -> ``linking.link_identity(method=self_claim_oauth)`` (A2).
The person is always the one in the session cookie; there is no ``person_id`` parameter.

Keys (never email):

* github: ``GET /user`` ``id`` (handle = ``login``), tenant = ``settings.github_tenant``
* google: ID token ``sub`` (handle = email, must be verified), tenant = ``hd`` or ``consumer``
* microsoft: ID token ``oid`` (handle = ``preferred_username``), tenant = ``tid``
  (personal accounts keep the MSA tenant ``9188040d-6c67-4c5b-b112-36a304b66dad``)

State hardening: the ``state`` is HMAC-signed, expires after 10 minutes, names the session's
person and the provider, is bound to an HttpOnly cookie set at ``/start`` (which also holds the PKCE
verifier and OIDC nonce, so neither ever travels in a URL) and is single-use.

Dev fallback: provider OAuth client id unset + ``dev_mode`` -> a clearly-labelled stub page where you
type the account id/handle; it completes through the same callback and the same checks.
Unset and not ``dev_mode`` -> 503.
"""
from __future__ import annotations

import hmac
import re
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from openresolve.api.me import go, message, render
from openresolve.auth import oidc
from openresolve.auth.session import FLOW_TTL, require_person, secure_cookie, sign, unsign
from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import Conflict, LinkMethod, Person
from openresolve.services.linking import LinkError, link_identity
from openresolve.services.shared_state import consume_flow, issue_flow

router = APIRouter(prefix="/me/link", include_in_schema=False)

PROVIDERS = ("github", "google", "microsoft")
LABELS = {"github": "GitHub", "google": "Google", "microsoft": "Microsoft"}
FLOW_COOKIE = "openresolve_link"
FLOW_COOKIE_PATH = "/me/link"
GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
CONFLICT_MSG = "This account is linked to someone else; an admin will review."


class AccountError(Exception):
    """The provider did not give us a usable, verified account. Message is safe to show."""


# --------------------------------------------------------------------------- config
def _client(provider: str) -> tuple[str, str]:
    return {
        "github": (settings.github_oauth_client_id, settings.github_oauth_client_secret),
        "google": (settings.google_oauth_client_id, settings.google_oauth_client_secret),
        "microsoft": (settings.microsoft_client_id, settings.microsoft_client_secret),
    }[provider]


def link_mode(provider: str) -> str | None:
    """``live`` (real OAuth), ``dev`` (stub page) or None (not configured -> 503)."""
    if _client(provider)[0]:
        return "live"
    # The typed-in stub must never sit behind a real IdP login: with SSO configured this is a real
    # deployment, and a stub would let anyone A2-claim any account id.
    return "dev" if settings.dev_mode and not settings.oidc_issuer else None


def redirect_uri(provider: str) -> str:
    return f"{settings.base_url}/me/link/{provider}/callback"


def oidc_provider(provider: str, http: httpx.Client) -> oidc.OIDCProvider:
    cid, secret = _client(provider)
    # allowed_tenants=None: linking accepts any Entra tenant or personal MSA; the tenant (tid) is part of the key.
    return oidc.preset(provider, client_id=cid, client_secret=secret, redirect_uri=redirect_uri(provider),
                       http=http, tenant="common", allowed_tenants=None)


def _check_provider(provider: str) -> str:
    if provider not in PROVIDERS:
        raise HTTPException(status_code=404, detail="unknown provider")
    mode = link_mode(provider)
    if mode is None:
        raise HTTPException(status_code=503, detail=f"{LABELS[provider]} linking is not configured")
    return mode


# --------------------------------------------------------------------------- state
def sign_state(person_id: str, provider: str, n: str, *, ttl: int = FLOW_TTL, now: float | None = None) -> str:
    return sign("link-state", {"pid": person_id, "prov": provider, "n": n}, ttl, now=now)


def check_state(db: Session, state: str, flow_cookie: str | None, *, person_id: str, provider: str) -> dict:
    """Validate state + browser binding + session binding, consume it, and return the flow cookie data."""
    st = unsign("link-state", state)
    if st is None:
        raise LinkError("invalid or expired state")
    if st.get("prov") != provider or not hmac.compare_digest(str(st.get("pid", "")), person_id):
        raise LinkError("state was issued to a different session")
    flow = unsign("link-flow", flow_cookie)
    if (flow is None or not hmac.compare_digest(str(flow.get("n", "")), str(st.get("n", "")))
            or flow.get("pid") != person_id or flow.get("prov") != provider):
        raise LinkError("state not bound to this browser")
    if not consume_flow(db, "link", str(st["n"])):
        raise LinkError("state already used")
    return flow


# --------------------------------------------------------------------------- provider calls
def github_account(http: httpx.Client, code: str, verifier: str) -> tuple[str, str, str]:
    cid, secret = _client("github")
    try:
        r = http.post(GITHUB_TOKEN_URL, headers={"Accept": "application/json"},
                      data={"client_id": cid, "client_secret": secret, "code": code,
                            "redirect_uri": redirect_uri("github"), "code_verifier": verifier})
        token = r.json().get("access_token") if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError, AttributeError) as e:
        raise AccountError("GitHub token exchange failed") from e
    if not isinstance(token, str) or not token:
        raise AccountError("GitHub token exchange failed")
    try:
        u = http.get(f"{settings.github_api_url.rstrip('/')}/user",
                     headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                              "X-GitHub-Api-Version": "2022-11-28"})
        user = u.json() if u.status_code == 200 else None
    except (httpx.HTTPError, ValueError) as e:
        raise AccountError("could not read your GitHub profile") from e
    if not isinstance(user, dict) or not isinstance(user.get("id"), int) or not user.get("login"):
        raise AccountError("could not read your GitHub profile")
    return settings.github_tenant, str(user["id"]), str(user["login"])


def google_account(claims: dict) -> tuple[str, str, str]:
    if claims.get("email_verified") not in (True, "true"):
        raise AccountError("Google reports this account's email as unverified")
    hd = claims.get("hd")
    tenant = hd if isinstance(hd, str) and hd else "consumer"
    return tenant, str(claims["sub"]), str(claims.get("email") or claims["sub"])


def microsoft_account(claims: dict) -> tuple[str, str, str]:
    oid, tid = claims.get("oid"), claims.get("tid")
    if not isinstance(oid, str) or not oid or not isinstance(tid, str) or not tid:
        raise AccountError("Microsoft did not return an account id")
    return tid, oid, str(claims.get("preferred_username") or oid)


def live_account(provider: str, http: httpx.Client, code: str, flow: dict) -> tuple[str, str, str]:
    if provider == "github":
        return github_account(http, code, flow["v"])
    try:
        claims = oidc_provider(provider, http).login(code, code_verifier=flow["v"], nonce=flow["nonce"])
    except oidc.OIDCError as e:
        raise AccountError(f"{LABELS[provider]} sign-in could not be verified ({e})") from e
    return google_account(claims) if provider == "google" else microsoft_account(claims)


_DEV_ID = re.compile(r"^[A-Za-z0-9._@:-]{1,128}$")


def dev_account(provider: str, dev_id: str, dev_handle: str, dev_tenant: str) -> tuple[str, str, str]:
    dev_id, dev_handle, dev_tenant = dev_id.strip(), dev_handle.strip(), dev_tenant.strip()
    if not _DEV_ID.match(dev_id):
        raise AccountError("enter an account id")
    if provider == "github":
        tenant = settings.github_tenant
    else:
        tenant = dev_tenant or {"google": "consumer", "microsoft": oidc.MSA_CONSUMER_TENANT}[provider]
    return tenant, dev_id, dev_handle or dev_id


def dev_defaults(provider: str) -> dict:
    return {
        "github": {"tenant": settings.github_tenant, "id_label": "GitHub user id (numeric)",
                   "handle_label": "GitHub login"},
        "google": {"tenant": settings.google_tenant, "id_label": "Google account id (sub)", "handle_label": "Email",
                   "tenant_hint": 'Workspace domain (hd), or "consumer" for personal Gmail'},
        "microsoft": {"tenant": settings.microsoft_tenant, "id_label": "Object id (oid)",
                      "handle_label": "preferred_username",
                      "tenant_hint": f"Entra tenant id (tid). Personal Outlook / M365: {oidc.MSA_CONSUMER_TENANT}"},
    }[provider]


# --------------------------------------------------------------------------- routes
@router.get("/{provider}/start")
def start(request: Request, provider: str, person: Person = Depends(require_person),
          db: Session = Depends(get_db), http: httpx.Client = Depends(oidc.http_client)):
    mode = _check_provider(provider)
    n = secrets.token_urlsafe(16)
    verifier, challenge = oidc.pkce_pair()
    nonce = oidc.new_nonce()
    state = sign_state(person.person_id, provider, n)
    if mode == "live":
        if provider == "github":
            url = GITHUB_AUTHORIZE_URL + "?" + urlencode({
                "client_id": _client("github")[0], "redirect_uri": redirect_uri("github"), "scope": "read:user",
                "state": state, "allow_signup": "false", "code_challenge": challenge, "code_challenge_method": "S256"})
        else:
            try:
                url = oidc_provider(provider, http).authorization_url(state=state, nonce=nonce,
                                                                      code_challenge=challenge)
            except oidc.OIDCError:
                return message(request, "Provider unavailable",
                               f"{LABELS[provider]} could not be reached. Try again later.", 502, person=person)
        resp: Response = RedirectResponse(url, status_code=303)
    else:
        resp = render(request, "me/link_stub.html", {
            "person": person, "provider": provider, "label": LABELS[provider], "state": state,
            "d": dev_defaults(provider)})
    issue_flow(db, "link", n, FLOW_TTL)  # single-use across replicas
    # Bind the flow to this browser: a state minted here cannot be completed from another browser.
    resp.set_cookie(FLOW_COOKIE, sign("link-flow", {"pid": person.person_id, "prov": provider, "n": n,
                                                    "v": verifier, "nonce": nonce}, FLOW_TTL),
                    max_age=FLOW_TTL, httponly=True, samesite="lax", path=FLOW_COOKIE_PATH,
                    secure=secure_cookie(request))
    return resp


@router.get("/{provider}/callback")
def callback(request: Request, provider: str, state: str = "", code: str = "", error: str = "",
             dev_id: str = "", dev_handle: str = "", dev_tenant: str = "",
             db: Session = Depends(get_db), person: Person = Depends(require_person),
             http: httpx.Client = Depends(oidc.http_client)):
    mode = _check_provider(provider)

    def fail(text: str):
        resp = message(request, f"Could not link {LABELS[provider]}", text, 400, person=person,
                       action=("/me", "Back to my identities"))
        resp.delete_cookie(FLOW_COOKIE, path=FLOW_COOKIE_PATH)
        return resp

    try:
        flow = check_state(db, state, request.cookies.get(FLOW_COOKIE), person_id=person.person_id,
                           provider=provider)
    except LinkError as e:
        return fail(f"{e}. Start again from your identities page.")
    try:
        if error:
            raise AccountError("authorization was cancelled")
        if mode == "live":
            if not code:
                raise AccountError("the provider returned no authorization code")
            tenant, external_id, handle = live_account(provider, http, code, flow)
        else:
            tenant, external_id, handle = dev_account(provider, dev_id, dev_handle, dev_tenant)
        result = link_identity(db, person_id=person.person_id, provider=provider, tenant=tenant,
                               external_id=external_id, handle=handle, method=LinkMethod.self_claim_oauth,
                               actor=f"user:{person.person_id}")
    except (AccountError, LinkError) as e:
        db.rollback()
        return fail(f"{str(e)[:1].upper()}{str(e)[1:]}.")
    db.commit()
    if isinstance(result, Conflict):
        resp = go("/me", CONFLICT_MSG, "err")
    else:
        resp = go("/me", f"Linked your {LABELS[provider]} account {result.handle or result.external_id} "
                         f"({result.assurance.value}).")
    resp.delete_cookie(FLOW_COOKIE, path=FLOW_COOKIE_PATH)
    return resp
