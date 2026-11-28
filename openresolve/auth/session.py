"""Person session for ``/me`` (self-view + self-service linking).

Mirrors the admin console's cookie signing (``openresolve/ui/routes.py``) with its own key, derived from
``settings.hmac_key`` with the label ``person-session``, and its own cookie names, so an admin cookie
can never be replayed as a person cookie or vice versa.

Cookie: HttpOnly, SameSite=Lax (the OAuth/OIDC redirects back to ``/me/...`` are top-level
cross-site GETs that must carry it), path ``/me``, 8 h expiry. It holds only a signed random session
id. The session itself is a ``web_session`` row (person_id, expiry, ``revoked_at``), so every replica
sees it and logout revokes it server-side. The per-session CSRF token is derived from the id.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import Person, PersonStatus
from openresolve.services.shared_state import create_session, load_session, revoke_session

SESSION_COOKIE = "openresolve_person"
FLASH_COOKIE = "openresolve_person_flash"
COOKIE_PATH = "/me"
SESSION_TTL = 8 * 3600
FLOW_TTL = 600  # login / link round-trips must finish within 10 minutes


# --------------------------------------------------------------------------- signing
def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _key() -> bytes:
    # Derived per call so a rotated settings.hmac_key (tests, reloads) takes effect immediately.
    return hmac.new(settings.hmac_key, b"person-session", hashlib.sha256).digest()


def _mac(purpose: str, data: str) -> str:
    return _b64e(hmac.new(_key(), f"openresolve-me|{purpose}|{data}".encode(), hashlib.sha256).digest())


def sign(purpose: str, payload: dict, ttl: int, *, now: float | None = None) -> str:
    exp = int((time.time() if now is None else now) + ttl)
    body = _b64e(json.dumps({**payload, "exp": exp}, separators=(",", ":")).encode())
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


# --------------------------------------------------------------------------- session
def secure_cookie(request: Request) -> bool:
    return request.url.scheme == "https" or settings.base_url.startswith("https://")


def issue_session(resp: Response, request: Request, db: Session, person_id: str) -> None:
    """Create a server-side session row and put its signed id in the cookie."""
    sid = create_session(db, "person", person_id, SESSION_TTL)
    resp.set_cookie(SESSION_COOKIE, sign("session", {"sid": sid}, SESSION_TTL), max_age=SESSION_TTL,
                    httponly=True, samesite="lax", path=COOKIE_PATH, secure=secure_cookie(request))


def clear_session(resp: Response) -> None:
    resp.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH)


def current_session(request: Request, db: Session) -> dict | None:
    """``{"pid", "sid", "nonce"}`` for a live session row, or None (bad signature, expired, logged out)."""
    signed = unsign("session", request.cookies.get(SESSION_COOKIE))
    sid = signed.get("sid") if signed else None
    row = load_session(db, "person", sid) if isinstance(sid, str) else None
    if row is None:
        return None
    return {"pid": row.subject, "sid": sid, "nonce": sid}


def end_session(db: Session, sess: dict | None) -> None:
    """Revoke the session row (logout), so the cookie stops working on every replica."""
    if sess is not None:
        revoke_session(db, sess.get("sid"))


def csrf_token(sess: dict) -> str:
    return _mac("csrf", sess["nonce"])


def check_csrf(sess: dict, token: str | None) -> None:
    if not token or not hmac.compare_digest(token, csrf_token(sess)):
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")


def require_person(request: Request, db: Session = Depends(get_db)) -> Person:
    """The logged-in, active person. Anonymous GETs are sent to /me/login; anything else is 401."""
    sess = current_session(request, db)
    if sess is None:
        if request.method == "GET":
            nxt = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            raise HTTPException(status_code=303, headers={"Location": f"/me/login?next={quote(nxt)}"})
        raise HTTPException(status_code=401, detail="login required")
    person = db.get(Person, sess["pid"])
    if person is None or person.status != PersonStatus.active:
        # Suspended / deprovisioned since login: the session dies with the account.
        end_session(db, sess)
        clear = f"{SESSION_COOKIE}=; Max-Age=0; Path={COOKIE_PATH}; HttpOnly; SameSite=lax"
        raise HTTPException(status_code=403, detail="account not active", headers={"Set-Cookie": clear})
    request.state.person_session = sess
    return person


def safe_next(nxt: str | None) -> str:
    if nxt and nxt.startswith("/me") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return "/me"


# --------------------------------------------------------------------------- flash
def set_flash(resp: Response, msg: str, kind: str = "ok") -> None:
    resp.set_cookie(FLASH_COOKIE, sign("flash", {"kind": kind, "msg": msg[:500]}, 120),
                    httponly=True, samesite="lax", path=COOKIE_PATH)


def pop_flash(request: Request) -> dict | None:
    return unsign("flash", request.cookies.get(FLASH_COOKIE))
