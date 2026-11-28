"""Person-facing pages under ``/me``: SSO login, the self-view, and removing your own A2 links.

Login: ``GET /me/login`` redirects to the IdP (``settings.oidc_*``, authorization code + PKCE + nonce);
``GET /me/callback`` verifies the ID token and maps ``settings.oidc_subject_claim`` to
``Person.idp_subject`` (with ``idp_issuer = settings.idp_issuer``). Only active people get a session.

Dev fallback: with no ``oidc_issuer`` and ``dev_mode`` on, ``/me/login`` is a clearly-labelled page
to pick an active person. With no ``oidc_issuer`` and ``dev_mode`` off, login is ``503``.
"""
from __future__ import annotations

import hmac
import secrets

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.auth import oidc
from openresolve.auth.session import (
    COOKIE_PATH,
    FLASH_COOKIE,
    FLOW_TTL,
    check_csrf,
    clear_session,
    csrf_token,
    current_session,
    end_session,
    issue_session,
    pop_flash,
    require_person,
    safe_next,
    secure_cookie,
    set_flash,
    sign,
    unsign,
)
from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import AccessLog, Identity, LinkEvent, LinkMethod, Person, PersonStatus
from openresolve.services.shared_state import consume_flow
from openresolve.ui.routes import _harden, templates

router = APIRouter(prefix="/me", include_in_schema=False)
LOGIN_FLOW_COOKIE = "openresolve_login"
LINK_PROVIDERS = (("github", "Link GitHub"), ("google", "Link Google account"), ("microsoft", "Link Microsoft account"))


# --------------------------------------------------------------------------- rendering
def render(request: Request, name: str, ctx: dict | None = None, status: int = 200) -> HTMLResponse:
    sess = getattr(request.state, "person_session", None)
    flash = pop_flash(request)
    context = {"csrf": csrf_token(sess) if sess else "", "flash": flash, "person": None, **(ctx or {})}
    resp = templates.TemplateResponse(request, name, context, status_code=status)
    if flash is not None:
        resp.delete_cookie(FLASH_COOKIE, path=COOKIE_PATH)
    _harden(resp)
    return resp


def message(request: Request, title: str, text: str, status: int, *, person: Person | None = None,
            action: tuple[str, str] | None = None) -> HTMLResponse:
    return render(request, "me/message.html", {"title": title, "text": text, "person": person,
                                                "action": action}, status=status)


def not_active(request: Request) -> HTMLResponse:
    # Deliberately generic: does not reveal whether the account is unknown, suspended or deprovisioned.
    return message(request, "Account not active",
                   "Your account is not active in the identity directory. Contact your administrator.", 403)


def go(url: str, msg: str | None = None, kind: str = "ok") -> RedirectResponse:
    resp = RedirectResponse(url, status_code=303)
    if msg:
        set_flash(resp, msg, kind)
    _harden(resp)
    return resp


def sso_mode() -> str | None:
    """``oidc`` (real IdP), ``dev`` (pick-a-person page) or None (not configured)."""
    if settings.oidc_issuer:
        return "oidc"
    return "dev" if settings.dev_mode else None


def login_provider(http) -> oidc.OIDCProvider:
    return oidc.preset("generic", issuer=settings.oidc_issuer, client_id=settings.oidc_client_id,
                       client_secret=settings.oidc_client_secret, redirect_uri=f"{settings.base_url}/me/callback",
                       http=http, scopes=settings.oidc_scopes,
                       allowed_tenants=tuple(settings.oidc_allowed_tenants))


def _start_session(request: Request, db: Session, person: Person, nxt: str) -> RedirectResponse:
    resp = go(safe_next(nxt))
    issue_session(resp, request, db, person.person_id)
    resp.delete_cookie(LOGIN_FLOW_COOKIE, path=COOKIE_PATH)
    return resp


# --------------------------------------------------------------------------- login
@router.get("/login")
def login(request: Request, next: str = "/me", db: Session = Depends(get_db), http=Depends(oidc.http_client)):
    mode = sso_mode()
    if mode is None:
        return message(request, "SSO not configured",
                       "Single sign-on is not configured for this directory. Ask your administrator to set "
                       "OPENRESOLVE_OIDC_ISSUER.", 503)
    if current_session(request, db):
        return go(safe_next(next))
    if mode == "dev":
        people = db.scalars(select(Person).where(Person.status == PersonStatus.active)
                            .order_by(Person.display_name, Person.person_id)).all()
        token = sign("dev-login", {"n": secrets.token_urlsafe(8)}, FLOW_TTL)
        return render(request, "me/login_dev.html", {"people": people, "next": safe_next(next), "token": token})
    if not settings.oidc_client_id:
        return message(request, "SSO not configured", "OPENRESOLVE_OIDC_CLIENT_ID is not set.", 503)
    verifier, challenge = oidc.pkce_pair()
    state, nonce = secrets.token_urlsafe(24), oidc.new_nonce()
    try:
        url = login_provider(http).authorization_url(state=state, nonce=nonce, code_challenge=challenge)
    except oidc.OIDCError:
        return message(request, "Sign-in unavailable",
                       "The identity provider could not be reached. Try again later.", 502)
    # No database write here: the state lives in the signed flow cookie until the callback uses it.
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(LOGIN_FLOW_COOKIE, sign("login", {"s": state, "n": nonce, "v": verifier, "next": safe_next(next)},
                                            FLOW_TTL),
                    max_age=FLOW_TTL, httponly=True, samesite="lax", path=COOKIE_PATH, secure=secure_cookie(request))
    _harden(resp)
    return resp


@router.get("/callback")
def callback(request: Request, state: str = "", code: str = "", error: str = "",
             db: Session = Depends(get_db), http=Depends(oidc.http_client)):
    if sso_mode() != "oidc":
        raise HTTPException(status_code=404)
    flow = unsign("login", request.cookies.get(LOGIN_FLOW_COOKIE))
    if error:
        return message(request, "Sign-in cancelled", "The identity provider did not sign you in.", 400,
                       action=("/me/login", "Try again"))
    if (flow is None or not state or not hmac.compare_digest(str(flow.get("s", "")), state)
            or not consume_flow(db, "login", state, flow["exp"])):
        return message(request, "Sign-in expired", "This sign-in link is invalid, expired or was already used.", 400,
                       action=("/me/login", "Sign in again"))
    if not code:
        return message(request, "Sign-in failed", "The identity provider returned no authorization code.", 400)
    try:
        claims = login_provider(http).login(code, code_verifier=flow["v"], nonce=flow["n"])
    except oidc.OIDCError:
        return message(request, "Sign-in failed", "We could not verify your sign-in. Try again.", 400,
                       action=("/me/login", "Try again"))
    subject = claims.get(settings.oidc_subject_claim)
    if settings.oidc_subject_claim == "email" and claims.get("email_verified") is not True:
        subject = None  # an unverified email must never pick the person
    if not isinstance(subject, str) or not subject:
        return not_active(request)
    person = db.scalars(select(Person).where(Person.idp_issuer == settings.idp_issuer,
                                             Person.idp_subject == subject)).first()
    if person is None or person.status != PersonStatus.active:
        return not_active(request)
    return _start_session(request, db, person, flow.get("next", "/me"))


@router.post("/dev-login")
def dev_login(request: Request, person_id: str = Form(""), token: str = Form(""), next: str = Form("/me"),
              db: Session = Depends(get_db)):
    if sso_mode() != "dev":
        raise HTTPException(status_code=404)
    if unsign("dev-login", token) is None:
        return message(request, "Sign-in expired", "Reload the sign-in page and try again.", 400,
                       action=("/me/login", "Sign in"))
    person = db.get(Person, person_id) if person_id else None
    if person is None or person.status != PersonStatus.active:
        return not_active(request)
    return _start_session(request, db, person, next)


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), db: Session = Depends(get_db)):
    sess = current_session(request, db)
    if sess is not None:
        check_csrf(sess, csrf)
        end_session(db, sess)
    resp = message(request, "Signed out", "You are signed out of the identity directory.", 200,
                   action=("/me/login", "Sign in again"))
    clear_session(resp)
    return resp


# --------------------------------------------------------------------------- self-view
def link_buttons() -> list[dict]:
    from openresolve.api.selfservice import link_mode
    return [{"provider": p, "label": label, "mode": link_mode(p)} for p, label in LINK_PROVIDERS]


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def me(request: Request, db: Session = Depends(get_db), person: Person = Depends(require_person)):
    identities = sorted(person.identities, key=lambda i: (i.revoked_at is not None, i.provider, i.tenant))
    history = db.scalars(select(LinkEvent).where(LinkEvent.person_id == person.person_id)
                         .order_by(LinkEvent.occurred_at.desc(), LinkEvent.event_id.desc()).limit(100)).all()
    accesses = db.scalars(select(AccessLog).where(AccessLog.person_id == person.person_id)
                          .order_by(AccessLog.id.desc()).limit(100)).all()
    return render(request, "me/index.html", {
        "person": person, "identities": identities, "history": history, "accesses": accesses,
        "buttons": link_buttons(), "removable": LinkMethod.self_claim_oauth,
        "id_handles": {i.identity_id: f"{i.provider}:{i.handle or i.external_id}" for i in person.identities},
    })


@router.post("/identities/{identity_id}/remove")
def remove_identity(request: Request, identity_id: str, csrf: str = Form(""), db: Session = Depends(get_db),
                    person: Person = Depends(require_person)):
    check_csrf(request.state.person_session, csrf)
    ident = db.get(Identity, identity_id)
    # Only your own, live, self-claimed (A2) links. Anything else looks like it does not exist.
    if (ident is None or ident.person_id != person.person_id or ident.revoked_at is not None
            or ident.link_method != LinkMethod.self_claim_oauth):
        raise HTTPException(status_code=404, detail="not_found")
    from openresolve.services.linking import revoke_identity
    revoke_identity(db, identity_id, actor=f"user:{person.person_id}", reason="removed by person")
    db.commit()
    return go("/me", f"Removed your {ident.provider} account {ident.handle or ident.external_id}.")
