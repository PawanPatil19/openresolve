"""Server-rendered admin console (Jinja2). Reads via ORM, mutates via openresolve.services.*.

Auth: admins sign in with the organisation's OIDC IdP (``/admin/login`` -> IdP -> ``/admin/callback``),
the same IdP as person SSO but with its own flow cookie, state, nonce and PKCE verifier. Only people in
``settings.admin_group`` (read from the ``settings.admin_groups_claim`` ID-token claim) or listed in
``settings.admins`` (IdP ``sub`` values, or emails the IdP marks verified) get in. Each admin's actions
are audited as ``admin:<email or sub>``.

The shared ``settings.admin_token`` can still be pasted at ``/admin/login``, but only in dev mode or with
``settings.admin_token_login`` set; those sessions act as ``admin:token`` and die when the token rotates.
Failed token pastes are rate-limited per client IP (shared with ``/admin/api`` bearer failures).

The session is a ``web_session`` row; the HttpOnly, SameSite=Strict cookie holds only its signed id, and
logout revokes the row. Every POST form carries a CSRF token derived from the session id.
Mutations go through the service layer (imported lazily), then we commit.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.orm import Session, selectinload

from openresolve.auth import oidc
from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import (
    ASSURANCE_RANK,
    AccessLog,
    Conflict,
    Identity,
    IdentityState,
    LinkEvent,
    LinkMethod,
    Person,
    PersonStatus,
    ProviderAccount,
    Suggestion,
)

HERE = Path(__file__).resolve().parent
TOKEN_ACTOR = "admin:token"
PROVIDERS = ("github", "slack")
PAGE_SIZE = 50
SESSION_COOKIE = "openresolve_admin"
FLASH_COOKIE = "openresolve_flash"
SESSION_TTL = 8 * 3600
# OIDC round-trip for admin sign-in. SameSite=Lax because the IdP redirect back is a cross-site GET.
LOGIN_FLOW_COOKIE = "openresolve_admin_login"
LOGIN_FLOW_PATH = "/admin/callback"
FLOW_TTL = 600

router = APIRouter(prefix="/admin", include_in_schema=False)
templates = Jinja2Templates(directory=str(HERE / "templates"))


# --------------------------------------------------------------------------- signing
def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _mac(purpose: str, data: str) -> str:
    return _b64e(hmac.new(settings.hmac_key, f"openresolve-ui|{purpose}|{data}".encode(), hashlib.sha256).digest())


def sign(purpose: str, payload: dict, ttl: int) -> str:
    body = _b64e(json.dumps({**payload, "exp": int(time.time()) + ttl}, separators=(",", ":")).encode())
    return f"{body}.{_mac(purpose, body)}"


def unsign(purpose: str, token: str | None) -> dict | None:
    if not token or token.count(".") != 1:
        return None
    body, sig = token.split(".")
    if not hmac.compare_digest(sig, _mac(purpose, body)):
        return None
    try:
        data = json.loads(_b64d(body))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or int(data.get("exp", 0)) < time.time():
        return None
    return data


def csrf_token(session: dict) -> str:
    return _mac("csrf", session["nonce"])


# --------------------------------------------------------------------------- auth deps
def _token_fp() -> str:
    """Fingerprint of the current admin token: rotating the token invalidates existing sessions."""
    return _mac("token-fp", settings.admin_token)


def token_login_enabled() -> bool:
    """The HTML token-paste login: dev mode, or explicitly enabled. Production consoles use SSO."""
    return settings.dev_mode or settings.admin_token_login


def sso_configured() -> bool:
    return bool(settings.oidc_issuer and settings.oidc_client_id)


def admin_rules_configured() -> bool:
    return bool(settings.admin_group or settings.admins)


def _rules_fp() -> str:
    """Fingerprint of the SSO and admin-access settings. Changing any of them (removing someone from
    OPENRESOLVE_ADMINS, renaming the group, another IdP) ends every SSO admin session."""
    rules = [settings.oidc_issuer, settings.oidc_client_id, settings.admin_group, settings.admin_groups_claim,
             sorted(settings.admins), sorted(settings.admin_tenants)]
    return _mac("admin-rules", json.dumps(rules, separators=(",", ":")))


def session_valid(sess: dict) -> bool:
    """Re-checked on every request: token sessions need the same token and token login on; SSO sessions
    need SSO and admin rules still configured, and unchanged."""
    if sess.get("kind") == "token":
        return token_login_enabled() and hmac.compare_digest(str(sess.get("tfp", "")), _token_fp())
    if sess.get("kind") == "sso":
        return (sso_configured() and admin_rules_configured()
                and hmac.compare_digest(str(sess.get("afp", "")), _rules_fp()))
    return False


def current_session(request: Request, db: Session) -> dict | None:
    """The live admin session (a ``web_session`` row named by the signed cookie), or None."""
    from openresolve.services.shared_state import load_session
    signed = unsign("session", request.cookies.get(SESSION_COOKIE))
    sid = signed.get("sid") if signed else None
    row = load_session(db, "admin", sid) if isinstance(sid, str) else None
    if row is None:
        return None
    sess = {**(row.data or {}), "actor": row.subject, "sid": sid, "nonce": sid}
    return sess if session_valid(sess) else None


def require_admin(request: Request, db: Session = Depends(get_db)) -> dict:
    sess = current_session(request, db)
    if sess is None:
        nxt = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        raise HTTPException(status_code=303, headers={"Location": f"/admin/login?next={quote(nxt)}"})
    request.state.admin_session = sess
    return sess


def check_csrf(sess: dict, token: str) -> None:
    if not token or not hmac.compare_digest(token, csrf_token(sess)):
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")


def _safe_next(nxt: str | None) -> str:
    if nxt and nxt.startswith("/admin") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return "/admin"


# --------------------------------------------------------------------------- rendering
def _fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is not None:
        value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%d %H:%M")


def _ago(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    s = int((datetime.now(UTC) - value).total_seconds())
    if s < 60:
        return "just now"
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{s // n}{unit} ago"
    return ""


def _enum(v) -> str:
    return getattr(v, "value", v) if v is not None else ""


templates.env.filters["dt"] = _fmt_dt
templates.env.filters["ago"] = _ago
templates.env.filters["ev"] = _enum
templates.env.filters["plabel"] = lambda p: {"github": "GitHub", "slack": "Slack"}.get(p, (p or "").capitalize())
templates.env.filters["d"] = lambda v: v.strftime("%Y-%m-%d") if v else "—"


def mask_email(email: str | None) -> str | None:
    if not email or "@" not in email:
        return None
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"


def _nav_counts(db: Session) -> dict:
    return {
        "conflicts": db.scalar(select(func.count()).select_from(Conflict).where(Conflict.status == "open")) or 0,
        "unmapped": db.scalar(select(func.count()).select_from(_unmapped_query().subquery())) or 0,
    }


def render(request: Request, db: Session, name: str, ctx: dict | None = None, status: int = 200) -> HTMLResponse:
    sess = getattr(request.state, "admin_session", None)
    flash = unsign("flash", request.cookies.get(FLASH_COOKIE))
    context = {
        "csrf": csrf_token(sess) if sess else "",
        "authed": sess is not None,
        "admin_name": sess.get("name", "") if sess else "",
        "flash": flash,
        "nav_counts": _nav_counts(db) if sess else {},
        "path": request.url.path,
        **(ctx or {}),
    }
    resp = templates.TemplateResponse(request, name, context, status_code=status)
    if flash is not None:
        resp.delete_cookie(FLASH_COOKIE, path="/admin")
    _harden(resp)
    return resp


def _harden(resp: Response) -> None:
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'")


def redirect(url: str, msg: str | None = None, kind: str = "ok") -> RedirectResponse:
    resp = RedirectResponse(url, status_code=303)
    if msg:
        resp.set_cookie(FLASH_COOKIE, sign("flash", {"kind": kind, "msg": msg[:500]}, 120),
                        httponly=True, samesite="strict", path="/admin")
    _harden(resp)
    return resp


# --------------------------------------------------------------------------- mutations
class ServiceUnavailable(Exception):
    pass


def _link_error_cls():
    try:
        from openresolve.services.linking import LinkError
        return LinkError
    except ImportError:  # pragma: no cover - only while services are being written
        return type("LinkErrorPlaceholder", (Exception,), {})


def mutate(db: Session, fn: Callable[[], Any], *, back: str, ok: str | Callable[[Any], str]):
    """Run a service call; commit on success, rollback + flash on expected errors."""
    link_error = _link_error_cls()
    try:
        result = fn()
    except (ImportError, AttributeError, NotImplementedError) as e:
        db.rollback()
        return redirect(back, f"That action is not available yet ({type(e).__name__}).", "err"), None
    except (link_error, ValueError, LookupError) as e:
        db.rollback()
        return redirect(back, str(e) or type(e).__name__, "err"), None
    db.commit()
    msg = ok(result) if callable(ok) else ok
    return redirect(back, msg), result


def _need(value: str, label: str, back: str) -> RedirectResponse | None:
    if not (value or "").strip():
        return redirect(back, f"{label} is required.", "err")
    return None


def _result_msg(result, linked: str) -> str:
    if isinstance(result, Conflict):
        return ("Conflict: that account is already linked to someone else. The existing link is frozen and "
                "a conflict was opened for review.")
    return linked


# --------------------------------------------------------------------------- queries
def _active_link_exists(provider_col, tenant_col, ext_col):
    return exists().where(and_(Identity.provider == provider_col, Identity.tenant == tenant_col,
                               Identity.external_id == ext_col, Identity.revoked_at.is_(None)))


def _unmapped_query(provider: str | None = None):
    q = select(ProviderAccount).where(
        ProviderAccount.deleted.is_(False), ProviderAccount.is_bot.is_(False),
        ~_active_link_exists(ProviderAccount.provider, ProviderAccount.tenant, ProviderAccount.external_id))
    if provider:
        q = q.where(ProviderAccount.provider == provider)
    return q


def best_identity(person: Person, provider: str) -> Identity | None:
    live = [i for i in person.identities if i.provider == provider and i.revoked_at is None]
    if not live:
        return None
    return max(live, key=lambda i: (i.state == IdentityState.active, ASSURANCE_RANK[_enum(i.assurance)]))


def _page(q, page: int):
    return q.limit(PAGE_SIZE).offset((max(page, 1) - 1) * PAGE_SIZE)


def _pager(total: int, page: int) -> dict:
    pages = max(1, -(-total // PAGE_SIZE))
    return {"page": min(max(page, 1), pages), "pages": pages, "total": total}


def _people_by_id(db: Session, ids) -> dict[str, Person]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {p.person_id: p for p in db.scalars(select(Person).where(Person.person_id.in_(ids)))}


# --------------------------------------------------------------------------- login
def _secure(request: Request) -> bool:
    return request.url.scheme == "https" or settings.base_url.startswith("https://")


def _issue_session(resp: Response, request: Request, db: Session, *, kind: str, actor: str, name: str) -> None:
    """Store a server-side admin session row; the cookie carries only its signed id."""
    from openresolve.services.shared_state import create_session
    data = {"kind": kind, "name": name[:200]}
    if kind == "token":
        data["tfp"] = _token_fp()
    else:
        data["afp"] = _rules_fp()
    sid = create_session(db, "admin", actor[:128], SESSION_TTL, data)
    resp.set_cookie(SESSION_COOKIE, sign("session", {"sid": sid}, SESSION_TTL), max_age=SESSION_TTL,
                    httponly=True, samesite="strict", path="/admin", secure=_secure(request))


def message(request: Request, db: Session, title: str, text: str, status: int, *,
            action: tuple[str, str] | None = None, refresh: str | None = None) -> HTMLResponse:
    return render(request, db, "message.html", {"title": title, "text": text, "action": action,
                                                "refresh": refresh}, status=status)


def _login_provider(http) -> oidc.OIDCProvider:
    return oidc.preset("generic", issuer=settings.oidc_issuer, client_id=settings.oidc_client_id,
                       client_secret=settings.oidc_client_secret, redirect_uri=f"{settings.base_url}/admin/callback",
                       http=http, scopes=settings.oidc_scopes, allowed_tenants=tuple(settings.oidc_allowed_tenants))


def _verified_email(claims: dict) -> str | None:
    email, verified = claims.get("email"), claims.get("email_verified")
    # Some IdPs send email_verified as the string "true".
    if verified is True or (isinstance(verified, str) and verified.strip().lower() == "true"):
        if isinstance(email, str) and "@" in email:
            return email.strip().lower()
    return None


MULTI_TENANT_SEGMENTS = ("common", "organizations", "consumers")


def multi_tenant_issuer(http) -> bool:
    """True for an Entra issuer shared by many tenants (``/common``, ``/organizations``, ``{tenantid}``)."""
    path = [p.lower() for p in settings.oidc_issuer.rstrip("/").split("/")]
    if any(seg in path for seg in MULTI_TENANT_SEGMENTS):
        return True
    try:
        return "{tenantid}" in _login_provider(http).metadata()["issuer"]
    except oidc.OIDCError:
        return True  # cannot tell: be strict


def is_admin(claims: dict, *, multi_tenant: bool = False) -> bool:
    """In ``admin_group`` (via ``admin_groups_claim``), or ``sub`` / verified email listed in ``admins``.

    With a multi-tenant issuer, group and email matches count only for a ``tid`` in ``admin_tenants``:
    anyone can make a same-named group, or an account with any email, in their own tenant.
    """
    tid = claims.get("tid")
    tenant_ok = not multi_tenant or (isinstance(tid, str) and tid.lower() in settings.admin_tenants)
    if settings.admin_group and tenant_ok:
        groups = claims.get(settings.admin_groups_claim)
        if isinstance(groups, str):
            groups = [groups]
        if isinstance(groups, list) and any(isinstance(g, str) and g == settings.admin_group for g in groups):
            return True
    sub, email = claims.get("sub"), _verified_email(claims)
    for entry in settings.admins:
        if "@" in entry:
            if tenant_ok and email is not None and entry.lower() == email:
                return True
        elif isinstance(sub, str) and entry == sub:
            return True
    return False


def flow_cookie_name(state: str) -> str:
    """One flow cookie per sign-in attempt, so a second tab does not break the first."""
    return f"{LOGIN_FLOW_COOKIE}_{hashlib.sha256(state.encode()).hexdigest()[:16]}"


def admin_identity(claims: dict) -> tuple[str, str]:
    """(audit actor, display name). The actor uses the verified email when there is one, else ``sub``."""
    who = _verified_email(claims) or str(claims.get("sub", ""))
    name = next((v for k in ("name", "preferred_username") if isinstance(v := claims.get(k), str) and v), who)
    return f"admin:{who}", name


def _sso_unavailable(request: Request, db: Session) -> HTMLResponse | None:
    if not sso_configured():
        return message(request, db, "Admin sign-in not configured",
                       "Single sign-on for the admin console is not configured. Set OPENRESOLVE_OIDC_ISSUER and "
                       "OPENRESOLVE_OIDC_CLIENT_ID.", 503)
    if not admin_rules_configured():
        return message(request, db, "Admin sign-in not configured",
                       "No one is allowed to sign in as an admin. Set OPENRESOLVE_ADMIN_GROUP or "
                       "OPENRESOLVE_ADMINS.", 503)
    return None


def _start_sso(request: Request, db: Session, nxt: str, http) -> Response:
    if (refused := _sso_unavailable(request, db)) is not None:
        return refused
    verifier, challenge = oidc.pkce_pair()
    state, nonce = secrets.token_urlsafe(24), oidc.new_nonce()
    try:
        url = _login_provider(http).authorization_url(state=state, nonce=nonce, code_challenge=challenge)
    except oidc.OIDCError:
        return message(request, db, "Sign-in unavailable", "The identity provider could not be reached. "
                       "Try again later.", 502)
    # No database write here: the state lives in the signed flow cookie until the callback uses it.
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(flow_cookie_name(state), sign("admin-login", {"s": state, "n": nonce, "v": verifier, "next": nxt},
                                            FLOW_TTL),
                    max_age=FLOW_TTL, httponly=True, samesite="lax", path=LOGIN_FLOW_PATH, secure=_secure(request))
    _harden(resp)
    return resp


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/admin", sso: int = 0, db: Session = Depends(get_db),
               http=Depends(oidc.http_client)):
    nxt = _safe_next(next)
    if current_session(request, db):
        return redirect(nxt)
    if sso or not token_login_enabled():
        return _start_sso(request, db, nxt, http)
    return render(request, db, "login.html", {"next": nxt, "sso": sso_configured()})


@router.get("/callback")
def sso_callback(request: Request, state: str = "", code: str = "", error: str = "",
                 db: Session = Depends(get_db), http=Depends(oidc.http_client)):
    if not sso_configured():
        raise HTTPException(status_code=404)
    if (refused := _sso_unavailable(request, db)) is not None:
        return refused
    again = ("/admin/login?sso=1", "Sign in again")
    if error:
        return message(request, db, "Sign-in cancelled", "The identity provider did not sign you in.", 400,
                       action=again)
    flow = unsign("admin-login", request.cookies.get(flow_cookie_name(state))) if state else None
    from openresolve.services.shared_state import consume_flow
    if (flow is None or not state or not hmac.compare_digest(str(flow.get("s", "")), state)
            or not consume_flow(db, "admin-login", state, flow["exp"])):
        return message(request, db, "Sign-in expired", "This sign-in link is invalid, expired or was already used.",
                       400, action=again)
    if not code:
        return message(request, db, "Sign-in failed", "The identity provider returned no authorization code.", 400,
                       action=again)
    try:
        claims = _login_provider(http).login(code, code_verifier=flow["v"], nonce=flow["n"])
    except oidc.OIDCError:
        return message(request, db, "Sign-in failed", "We could not verify your sign-in. Try again.", 400,
                       action=again)
    if not is_admin(claims, multi_tenant=multi_tenant_issuer(http)):
        return message(request, db, "Not an admin", "You signed in, but your account is not allowed to use the "
                       "admin console. Ask an administrator to add you to the admin group.", 403)
    actor, name = admin_identity(claims)
    nxt = _safe_next(flow.get("next"))
    # The session cookie is SameSite=Strict, so a redirect chain that started at the IdP would not send it.
    # A same-site page that moves on by itself does.
    resp = message(request, db, "Signed in", f"Signed in as {name}.", 200, action=(nxt, "Continue"), refresh=nxt)
    _issue_session(resp, request, db, kind="sso", actor=actor, name=name)
    resp.delete_cookie(flow_cookie_name(state), path=LOGIN_FLOW_PATH)
    return resp


@router.post("/login")
def login(request: Request, token: str = Form(""), next: str = Form("/admin"), db: Session = Depends(get_db)):
    if not token_login_enabled():
        raise HTTPException(status_code=404)
    from openresolve.services.shared_state import client_ip, record_login_failure
    ctx = {"next": _safe_next(next), "sso": sso_configured()}
    # A valid token always gets in. Only failures are counted, and only failures over the budget get 429.
    if not token or not hmac.compare_digest(token.encode(), settings.admin_token.encode()):
        if wait := record_login_failure(db, client_ip(request)):
            page = render(request, db, "login.html",
                          {**ctx, "error": "Too many failed attempts. Try again later."}, status=429)
            page.headers["Retry-After"] = str(wait)
            return page
        return render(request, db, "login.html", {**ctx, "error": "That token is not valid."}, status=401)
    resp = redirect(_safe_next(next))
    _issue_session(resp, request, db, kind="token", actor=TOKEN_ACTOR, name="admin token")
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), db: Session = Depends(get_db),
           sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    from openresolve.services.shared_state import revoke_session
    revoke_session(db, sess.get("sid"))  # server-side: the cookie stops working on every replica
    request.state.admin_session = None
    resp = message(request, db, "Signed out", "You are signed out of the admin console.", 200,
                   action=("/admin/login?sso=1" if sso_configured() else "/admin/login", "Sign in again"))
    resp.delete_cookie(SESSION_COOKIE, path="/admin")
    return resp


# --------------------------------------------------------------------------- overview
def _scan_signals(db: Session):
    try:
        from openresolve.services.anomaly import scan_signals
    except ImportError:
        return None
    try:
        raw = scan_signals(db)
    except NotImplementedError:
        return None
    labels = {"high_miss_ratio": "High miss ratio", "sequential_subjects": "Sequential subject lookups"}
    out = []
    for s in raw or []:
        if isinstance(s, dict):
            d = dict(s)
        elif hasattr(s, "__dict__"):
            d = {k: v for k, v in vars(s).items() if not k.startswith("_")}
        else:
            d = {"message": str(s)}
        kind = str(d.pop("signal", None) or d.pop("kind", None) or d.pop("type", None) or "signal")
        client = d.pop("client_id", None)
        severity = str(d.pop("severity", None) or d.pop("level", None) or "warn")
        message = d.pop("message", None)
        if message is None:
            if kind == "high_miss_ratio" and {"calls", "misses"} <= d.keys():
                pct = round(100 * float(d.get("ratio", 0)))
                message = f"{d['misses']} of {d['calls']} calls missed or denied ({pct}%)"
            elif kind == "sequential_subjects" and "run_length" in d:
                message = f"{d['run_length']} consecutive numeric IDs looked up in {d.get('calls', '?')} calls"
            else:
                message = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in d.items())
        out.append({"severity": severity, "title": labels.get(kind, kind.replace("_", " ").capitalize()),
                    "client": client, "message": str(message)})
    return out


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def overview(request: Request, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    active_people = db.scalar(select(func.count()).select_from(Person).where(Person.status == PersonStatus.active)) or 0
    linked = {}
    for provider in PROVIDERS:
        n = db.scalar(
            select(func.count(func.distinct(Identity.person_id))).join(Person).where(
                Person.status == PersonStatus.active, Identity.provider == provider,
                Identity.revoked_at.is_(None), Identity.state == IdentityState.active,
                Identity.assurance.in_(["A2", "A3"]))) or 0
        linked[provider] = {"n": n, "pct": round(100 * n / active_people) if active_people else 0}
    since = datetime.now(UTC) - timedelta(hours=24)
    resolves = {"hit": 0, "miss": 0, "denied": 0, "throttled": 0}
    for result, n in db.execute(select(AccessLog.result, func.count()).where(AccessLog.occurred_at >= since)
                                .group_by(AccessLog.result)):
        resolves[result] = n
    stats = {
        "active_people": active_people,
        "linked": linked,
        "unmapped": db.scalar(select(func.count()).select_from(_unmapped_query().subquery())) or 0,
        "conflicts": db.scalar(select(func.count()).select_from(Conflict).where(Conflict.status == "open")) or 0,
        "suggestions": db.scalar(select(func.count()).select_from(Suggestion).where(Suggestion.status == "open")) or 0,
        "resolves": resolves,
    }
    recent = db.scalars(
        select(LinkEvent).order_by(LinkEvent.occurred_at.desc(), LinkEvent.event_id.desc()).limit(8)
    ).all()
    return render(request, db, "overview.html", {
        "stats": stats, "signals": _scan_signals(db), "recent": recent,
        "people": _people_by_id(db, [e.person_id for e in recent]),
    })


@router.post("/sync")
def sync_now(csrf: str = Form(""), db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)

    def call():
        from openresolve.services.sync import run_sync
        return run_sync(db)

    def summary(stats):
        if isinstance(stats, dict) and stats:
            parts = []
            for prov, s in stats.items():
                if isinstance(s, dict):
                    parts.append(f"{prov}: " + ", ".join(f"{k} {v}" for k, v in s.items()))
            if parts:
                return "Sync finished. " + "; ".join(parts)
        return "Sync finished."

    return mutate(db, call, back="/admin", ok=summary)[0]


# --------------------------------------------------------------------------- people
@router.get("/people", response_class=HTMLResponse)
def people(request: Request, q: str = "", status: str = "", page: int = 1,
           db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    query = select(Person)
    if q.strip():
        query = query.where(Person.display_name.ilike(f"%{q.strip()}%"))
    if status in PersonStatus.__members__:
        query = query.where(Person.status == PersonStatus(status))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    pager = _pager(total, page)
    rows = db.scalars(_page(query.options(selectinload(Person.identities))
                            .order_by(func.lower(Person.display_name), Person.person_id), pager["page"])).all()
    items = [{"p": p, "links": {prov: best_identity(p, prov) for prov in PROVIDERS}} for p in rows]
    return render(request, db, "people.html", {
        "items": items, "q": q, "status": status, "statuses": [s.value for s in PersonStatus], "pager": pager,
        "providers": PROVIDERS,
    })


def _get_person(db: Session, person_id: str) -> Person:
    p = db.get(Person, person_id)
    if p is None:
        raise HTTPException(404, "Person not found")
    return p


@router.get("/people/{person_id}", response_class=HTMLResponse)
def person_detail(request: Request, person_id: str, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    p = _get_person(db, person_id)
    email = None
    if p.pii is not None and p.pii.email_ciphertext:
        try:
            from openresolve.crypto import decrypt
            email = mask_email(decrypt(p.pii.email_ciphertext))
        except Exception:  # bad key / corrupt ciphertext: never show raw bytes
            email = "(unreadable)"
    identities = sorted(p.identities, key=lambda i: (i.revoked_at is not None, i.provider, i.tenant))
    history = db.scalars(select(LinkEvent).where(LinkEvent.person_id == p.person_id)
                         .order_by(LinkEvent.occurred_at.desc(), LinkEvent.event_id.desc()).limit(100)).all()
    accesses = db.scalars(select(AccessLog).where(AccessLog.person_id == p.person_id)
                          .order_by(AccessLog.id.desc()).limit(100)).all()
    suggestions = db.scalars(select(Suggestion).where(Suggestion.person_id == p.person_id,
                                                      Suggestion.status == "open")).all()
    return render(request, db, "person.html", {
        "p": p, "email": email, "identities": identities, "history": history, "accesses": accesses,
        "suggestions": suggestions, "providers": PROVIDERS,
        "default_tenants": {"github": settings.github_tenant, "slack": settings.slack_tenant},
        "id_handles": {i.identity_id: f"{i.provider}:{i.handle or i.external_id}" for i in p.identities},
    })


@router.get("/people/{person_id}/identities/{identity_id}/revoke", response_class=HTMLResponse)
def revoke_confirm(request: Request, person_id: str, identity_id: str, db: Session = Depends(get_db),
                   _: dict = Depends(require_admin)):
    p = _get_person(db, person_id)
    ident = db.get(Identity, identity_id)
    if ident is None or ident.person_id != p.person_id:
        raise HTTPException(404, "Identity not found")
    return render(request, db, "revoke.html", {"p": p, "i": ident})


@router.post("/people/{person_id}/identities/{identity_id}/revoke")
def revoke(person_id: str, identity_id: str, reason: str = Form(""), csrf: str = Form(""),
           db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    back = f"/admin/people/{person_id}"
    if (err := _need(reason, "A reason", f"{back}/identities/{identity_id}/revoke")) is not None:
        return err

    def call():
        from openresolve.services.linking import revoke_identity
        return revoke_identity(db, identity_id, actor=sess["actor"], reason=reason.strip())

    return mutate(db, call, back=back, ok="Link revoked. The person will be notified.")[0]


@router.post("/people/{person_id}/link")
def manual_link(person_id: str, provider: str = Form(""), tenant: str = Form(""), external_id: str = Form(""),
                handle: str = Form(""), justification: str = Form(""), csrf: str = Form(""),
                db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    back = f"/admin/people/{person_id}"
    if provider not in PROVIDERS:
        return redirect(back, "Pick a provider.", "err")
    for value, label in ((external_id, "External ID"), (justification, "A justification")):
        if (err := _need(value, label, back)) is not None:
            return err
    tenant = tenant.strip() or {"github": settings.github_tenant, "slack": settings.slack_tenant}[provider]
    _get_person(db, person_id)

    def call():
        from openresolve.services.linking import link_identity
        return link_identity(db, person_id=person_id, provider=provider, tenant=tenant,
                             external_id=external_id.strip(), handle=handle.strip() or None,
                             method=LinkMethod.admin_manual, actor=sess["actor"], reason=justification.strip())

    return mutate(db, call, back=back,
                  ok=lambda r: _result_msg(r, "Manual A1 link added. The person will be notified."))[0]


@router.get("/people/{person_id}/deprovision", response_class=HTMLResponse)
def deprovision_confirm(request: Request, person_id: str, db: Session = Depends(get_db),
                        _: dict = Depends(require_admin)):
    p = _get_person(db, person_id)
    live = [i for i in p.identities if i.revoked_at is None]
    return render(request, db, "deprovision.html", {"p": p, "live": live})


@router.post("/people/{person_id}/deprovision")
def deprovision(person_id: str, reason: str = Form(""), confirm: str = Form(""), csrf: str = Form(""),
                db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    step = f"/admin/people/{person_id}/deprovision"
    if (err := _need(reason, "A reason", step)) is not None:
        return err
    if confirm != "yes":
        return redirect(step, "Tick the confirmation box to continue.", "err")

    def call():
        from openresolve.services.lifecycle import deprovision_person
        return deprovision_person(db, person_id, actor=sess["actor"], reason=reason.strip())

    return mutate(db, call, back=f"/admin/people/{person_id}",
                  ok="Person deprovisioned. All links were revoked.")[0]


# --------------------------------------------------------------------------- queues
@router.get("/queues/unmapped", response_class=HTMLResponse)
def unmapped(request: Request, provider: str = "", page: int = 1,
             db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    prov = provider if provider in PROVIDERS else None
    q = _unmapped_query(prov)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    pager = _pager(total, page)
    accounts = db.scalars(_page(q.order_by(ProviderAccount.provider, ProviderAccount.handle), pager["page"])).all()
    sq = select(Suggestion).where(Suggestion.status == "open")
    if prov:
        sq = sq.where(Suggestion.provider == prov)
    suggestions = db.scalars(sq.order_by(Suggestion.score.desc(), Suggestion.id)).all()
    acct_handles = {}
    if suggestions:
        for a in db.scalars(select(ProviderAccount).where(
                or_(*[and_(ProviderAccount.provider == s.provider, ProviderAccount.tenant == s.tenant,
                           ProviderAccount.external_id == s.external_id) for s in suggestions]))):
            acct_handles[(a.provider, a.tenant, a.external_id)] = a.handle
    return render(request, db, "unmapped.html", {
        "accounts": accounts, "pager": pager, "provider": prov or "", "providers": PROVIDERS,
        "suggestions": suggestions, "acct_handles": acct_handles,
        "people": _people_by_id(db, [s.person_id for s in suggestions]),
    })


@router.post("/suggestions/{suggestion_id}/accept")
def accept(suggestion_id: int, reason: str = Form(""), csrf: str = Form(""),
           db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    back = "/admin/queues/unmapped"
    if (err := _need(reason, "A reason", back)) is not None:
        return err

    def call():
        from openresolve.services.linking import accept_suggestion
        return accept_suggestion(db, suggestion_id, actor=sess["actor"], reason=reason.strip())

    return mutate(db, call, back=back,
                  ok=lambda r: _result_msg(r, "Suggestion accepted as an A1 admin link. "
                                              "The person will be notified."))[0]


@router.post("/suggestions/{suggestion_id}/dismiss")
def dismiss(suggestion_id: int, reason: str = Form(""), csrf: str = Form(""),
            db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)

    def call():
        from openresolve.services.linking import dismiss_suggestion
        return dismiss_suggestion(db, suggestion_id, actor=sess["actor"], reason=reason.strip() or None)

    return mutate(db, call, back="/admin/queues/unmapped", ok="Suggestion dismissed.")[0]


DECISIONS = {
    "keep_existing": "Keep existing link",
    "award_claimant": "Award to claimant",
    "revoke_both": "Revoke both",
}


@router.get("/queues/conflicts", response_class=HTMLResponse)
def conflicts(request: Request, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    rows = db.scalars(select(Conflict).where(Conflict.status == "open").order_by(Conflict.created_at)).all()
    existing = {i.identity_id: i for i in db.scalars(
        select(Identity).where(Identity.identity_id.in_([c.existing_identity_id for c in rows])))} if rows else {}
    people_map = _people_by_id(db, [c.claimant_person_id for c in rows] + [i.person_id for i in existing.values()])
    recent = db.scalars(select(Conflict).where(Conflict.status != "open")
                        .order_by(Conflict.resolved_at.desc()).limit(10)).all()
    return render(request, db, "conflicts.html", {
        "rows": rows, "existing": existing, "people": people_map, "decisions": DECISIONS, "recent": recent,
    })


@router.post("/conflicts/{conflict_id}/resolve")
def resolve_conflict_view(conflict_id: int, decision: str = Form(""), reason: str = Form(""), csrf: str = Form(""),
                          db: Session = Depends(get_db), sess: dict = Depends(require_admin)):
    check_csrf(sess, csrf)
    back = "/admin/queues/conflicts"
    if decision not in DECISIONS:
        return redirect(back, "Choose a decision.", "err")
    if (err := _need(reason, "A reason", back)) is not None:
        return err

    def call():
        from openresolve.services.linking import resolve_conflict
        return resolve_conflict(db, conflict_id, decision=decision, actor=sess["actor"], reason=reason.strip())

    return mutate(db, call, back=back, ok=f"Conflict #{conflict_id} resolved: {DECISIONS[decision].lower()}.")[0]


# --------------------------------------------------------------------------- audit
ACCESS_RESULTS = ("hit", "miss", "denied", "throttled")


@router.get("/audit", response_class=HTMLResponse)
def audit(request: Request, tab: str = "links", actor: str = "", action: str = "", client_id: str = "",
          result: str = "", page: int = 1, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    tab = "access" if tab == "access" else "links"
    if tab == "links":
        q = select(LinkEvent)
        if actor.strip():
            q = q.where(LinkEvent.actor.ilike(f"%{actor.strip()}%"))
        if action.strip():
            q = q.where(LinkEvent.action == action.strip())
        order = LinkEvent.event_id.desc()
        actions = db.scalars(select(LinkEvent.action).distinct().order_by(LinkEvent.action)).all()
    else:
        q = select(AccessLog)
        if client_id.strip():
            q = q.where(AccessLog.client_id == client_id.strip())
        if result in ACCESS_RESULTS:
            q = q.where(AccessLog.result == result)
        order = AccessLog.id.desc()
        actions = []
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    pager = _pager(total, page)
    rows = db.scalars(_page(q.order_by(order), pager["page"])).all()
    clients = db.scalars(select(AccessLog.client_id).distinct().order_by(AccessLog.client_id)).all() \
        if tab == "access" else []
    filters = {"tab": tab, "actor": actor, "action": action, "client_id": client_id, "result": result}
    qs = "&".join(f"{k}={quote(v)}" for k, v in filters.items() if v)
    return render(request, db, "audit.html", {
        "tab": tab, "rows": rows, "pager": pager, "f": filters, "qs": qs, "actions": actions, "clients": clients,
        "results": ACCESS_RESULTS, "people": _people_by_id(db, [r.person_id for r in rows]),
    })


# --------------------------------------------------------------------------- app wiring
def mount_static(app: FastAPI) -> None:
    """Mount /admin/static and redirect the site root to the console."""
    app.mount("/admin/static", StaticFiles(directory=str(HERE / "static")), name="admin-static")

    @app.get("/", include_in_schema=False)
    def _root():
        return RedirectResponse("/admin", status_code=307)
