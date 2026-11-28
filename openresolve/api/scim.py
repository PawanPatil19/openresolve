"""SCIM 2.0 inbound (Users only). The IdP pushes create/update/deactivate; we never pull."""
import hmac
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from openresolve.config import settings
from openresolve.crypto import decrypt, email_hmac
from openresolve.db import get_db
from openresolve.models import Person, PersonStatus, PiiVault
from openresolve.services import lifecycle
from openresolve.services.linking import LinkError

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
SCIM_JSON = "application/scim+json"


def require_scim(authorization: str | None = Header(default=None)) -> None:
    expected = f"Bearer {settings.scim_token}"
    if not authorization or not hmac.compare_digest(authorization.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="invalid SCIM token")


router = APIRouter(prefix="/scim/v2", tags=["scim"], dependencies=[Depends(require_scim)])


def scim_error(status: int, detail: str, scim_type: str | None = None) -> JSONResponse:
    body = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return JSONResponse(body, status_code=status, media_type=SCIM_JSON)


def to_resource(person: Person) -> dict:
    """Minimal SCIM User echo. Email is the IdP's own data, returned only to the IdP."""
    email = decrypt(person.pii.email_ciphertext) if person.pii is not None else None
    res: dict[str, Any] = {"schemas": [USER_SCHEMA], "id": person.person_id, "externalId": person.idp_subject,
           "userName": email or person.idp_subject, "displayName": person.display_name,
           "active": person.status == PersonStatus.active,
           "meta": {"resourceType": "User", "location": f"/scim/v2/Users/{person.person_id}",
                    "created": person.created_at.isoformat() if person.created_at else None,
                    "lastModified": person.updated_at.isoformat() if person.updated_at else None}}
    if email:
        res["emails"] = [{"value": email, "primary": True}]
    return res


def _respond(person: Person, status: int = 200) -> JSONResponse:
    return JSONResponse(to_resource(person), status_code=status, media_type=SCIM_JSON)


def _load(db: Session, user_id: str) -> Person:
    person = db.get(Person, user_id)
    if person is None:
        raise HTTPException(status_code=404, detail="User not found")
    return person


@router.get("/Users")
def list_users(filter: str | None = None, db: Session = Depends(get_db)):
    """Supports the lookups IdPs do before create: ``userName eq "x"`` and ``externalId eq "x"``."""
    q = select(Person)
    if filter:
        attr, _, value = filter.partition(" eq ")
        value = value.strip().strip('"')
        attr = attr.strip()
        if attr == "userName":
            q = q.join(PiiVault).where(PiiVault.email_hmac == email_hmac(value))
        elif attr == "externalId":
            q = q.where(Person.idp_issuer == settings.idp_issuer, Person.idp_subject == value)
        else:
            return scim_error(400, f"unsupported filter {filter}", "invalidFilter")
    people = list(db.scalars(q.order_by(Person.created_at)))
    return JSONResponse({"schemas": [LIST_SCHEMA], "totalResults": len(people), "startIndex": 1,
                         "itemsPerPage": len(people), "Resources": [to_resource(p) for p in people]},
                        media_type=SCIM_JSON)


@router.post("/Users")
async def create_user(request: Request, db: Session = Depends(get_db)):
    body = await request.json()
    try:
        if lifecycle.find_by_subject(db, lifecycle.scim_subject(body)) is not None:
            return scim_error(409, "User already exists", "uniqueness")
        person = lifecycle.upsert_person_from_scim(db, body)
        lifecycle.apply_scim_active(db, person, body.get("active"))
    except LinkError as e:
        return scim_error(400, str(e), "invalidValue")
    db.commit()
    return _respond(person, 201)


@router.get("/Users/{user_id}")
def get_user(user_id: str, db: Session = Depends(get_db)):
    return _respond(_load(db, user_id))


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, db: Session = Depends(get_db)):
    person = _load(db, user_id)
    body = await request.json()
    # Without externalId, scim_subject() would fall back to our own `id` and overwrite idp_subject
    # (breaking GitHub SAML A3 matching and externalId lookups). Keep the existing subject instead.
    body = {**body, "externalId": body.get("externalId") or person.idp_subject}
    try:
        lifecycle.upsert_person_from_scim(db, body, person=person)
        lifecycle.apply_scim_active(db, person, body.get("active"))
    except LinkError as e:
        return scim_error(400, str(e), "invalidValue")
    db.commit()
    return _respond(person)


def _to_bool(v) -> bool | None:
    """SCIM booleans (some IdPs send "True"/"False" strings). Anything else is None (invalid).

    Never coerce garbage to False: active=false triggers an irreversible deprovision.
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    return None


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, db: Session = Depends(get_db)):
    """PatchOp: ``replace`` of ``active`` (path or value-dict form) plus name/emails/externalId."""
    person = _load(db, user_id)
    body = await request.json()
    active: bool | None = None
    changes: dict = {}
    for op in body.get("Operations", []):
        kind = str(op.get("op", "")).lower()
        if kind not in ("replace", "add"):
            return scim_error(400, f"unsupported op {op.get('op')}", "invalidSyntax")
        path, value = op.get("path"), op.get("value")
        items = value.items() if path is None and isinstance(value, dict) else [(path, value)]
        for key, val in items:
            if isinstance(key, str) and key.lower() == "active":
                active = _to_bool(val)
                if active is None:
                    return scim_error(400, f"invalid value for active: {val!r}", "invalidValue")
            elif key in ("name", "emails", "externalId", "displayName", "userName"):
                changes[key] = val
            elif key and key.startswith("name."):
                changes.setdefault("name", {})[key.split(".", 1)[1]] = val
    try:
        if changes:
            current = {"externalId": person.idp_subject, **to_resource(person)}
            current.pop("displayName", None)  # label is derived from name
            if person.pii is not None and person.pii.name_ciphertext:
                given, _, family = (decrypt(person.pii.name_ciphertext) or "").partition(" ")
                current["name"] = {"givenName": given, "familyName": family}
            name = {**current.get("name", {}), **(changes.pop("name", None) or {})}
            lifecycle.upsert_person_from_scim(db, {**current, **changes, "name": name}, person=person)
        lifecycle.apply_scim_active(db, person, active)
    except LinkError as e:
        return scim_error(400, str(e), "invalidValue")
    db.commit()
    return _respond(person)


@router.delete("/Users/{user_id}", status_code=204)
def delete_user(user_id: str, db: Session = Depends(get_db)):
    """SCIM DELETE = deprovision. The person row is kept for audit; all links are revoked."""
    person = _load(db, user_id)
    lifecycle.deprovision_person(db, person.person_id, actor="system:scim", reason="SCIM DELETE")
    db.commit()
    return None
