"""Person session for ``/me`` (self-view + self-service linking).

Mirrors the admin console's cookie signing (``openresolve/ui/routes.py``) with its own key, derived from
``settings.hmac_key`` with the label ``person-session``, and its own cookie names, so an admin cookie
can never be replayed as a person cookie or vice versa.

Cookie: HttpOnly, SameSite=Lax (the OAuth/OIDC redirects back to ``/me/...`` are top-level
cross-site GETs that must carry it), path ``/me``, 8 h expiry. It holds ``pid`` (person_id),
``exp`` and a random ``nonce`` from which the per-session CSRF token is derived.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.db import get_db
from openresolve.models import Person, PersonStatus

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


# --------------------------------------------------------------------------- single use
class SingleUse:
    """In-process set of consumed one-time ids (expiring). Like the quota limiter: one replica only."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def consume(self, key: str, exp: float) -> bool:
        """True the first time ``key`` is seen, False on replay."""
        now = time.time()
        with self._lock:
            for k in [k for k, e in self._seen.items() if e < now]:
                del self._seen[k]
            if not key or key in self._seen:
                return False
            self._seen[key] = float(exp)
            return True


used_flows = SingleUse()


# --------------------------------------------------------------------------- session
def secure_cookie(request: Request) -> bool:
    return request.url.scheme == "https" or settings.base_url.startswith("https://")


def issue_session(resp: Response, request: Request, person_id: str) -> None:
    token = sign("session", {"pid": person_id, "nonce": secrets.token_urlsafe(16)}, SESSION_TTL)
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="lax",
                    path=COOKIE_PATH, secure=secure_cookie(request))


def clear_session(resp: Response) -> None:
    resp.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH)


def current_session(request: Request) -> dict | None:
    sess = unsign("session", request.cookies.get(SESSION_COOKIE))
    if sess is None or not isinstance(sess.get("pid"), str) or not isinstance(sess.get("nonce"), str):
        return None
    return sess


def csrf_token(sess: dict) -> str:
    return _mac("csrf", sess["nonce"])


def check_csrf(sess: dict, token: str | None) -> None:
    if not token or not hmac.compare_digest(token, csrf_token(sess)):
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")


def require_person(request: Request, db: Session = Depends(get_db)) -> Person:
    """The logged-in, active person. Anonymous GETs are sent to /me/login; anything else is 401."""
    sess = current_session(request)
    if sess is None:
        if request.method == "GET":
            nxt = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            raise HTTPException(status_code=303, headers={"Location": f"/me/login?next={quote(nxt)}"})
        raise HTTPException(status_code=401, detail="login required")
    person = db.get(Person, sess["pid"])
    if person is None or person.status != PersonStatus.active:
        # Suspended / deprovisioned since login: the session dies with the account.
        raise HTTPException(status_code=403, detail="account not active",
                            headers={"Set-Cookie": f"{SESSION_COOKIE}=; Max-Age=0; Path={COOKIE_PATH}; HttpOnly; SameSite=lax"})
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
