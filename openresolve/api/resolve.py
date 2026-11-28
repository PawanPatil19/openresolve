"""Resolve API: `POST /v1/resolve` and `POST /v1/resolve:batch`.

Not permitted and not found return the identical 404 body (anti-enumeration).
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from openresolve.db import get_db
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry
from openresolve.services.quotas import get_limiter
from openresolve.services.resolver import ResolveResult, parse_ref, resolve

router = APIRouter(prefix="/v1", tags=["resolve"])

MAX_BATCH = 50
NOT_FOUND = {"detail": "not_found"}

_bearer = HTTPBearer(auto_error=False)
Provider = Field(pattern=r"^[a-z][a-z0-9_\-]{0,31}$")
Purpose = Field(min_length=1, max_length=128)
MinAssurance = Literal["A1", "A2", "A3"]


def _check_ref(v: str) -> str:
    parse_ref(v)  # ValueError -> 422
    return v


class ResolveIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_: str = Field(alias="from", max_length=300)
    to: str = Provider
    purpose: str = Purpose
    min_assurance: MinAssurance | None = None

    @field_validator("from_")
    @classmethod
    def _ref(cls, v: str) -> str:
        return _check_ref(v)


class BatchIn(BaseModel):
    to: str = Provider
    purpose: str = Purpose
    min_assurance: MinAssurance | None = None
    subjects: list[str] = Field(min_length=1, max_length=MAX_BATCH)

    @field_validator("subjects")
    @classmethod
    def _refs(cls, v: list[str]) -> list[str]:
        return [_check_ref(s) for s in v]


class ResolveOut(BaseModel):
    ref: str
    handle: str | None
    assurance: str
    fresh_until: str


class BatchOut(BaseModel):
    results: list[ResolveOut | None]


def authenticated_client(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> Client:
    client = get_registry().authenticate(creds.credentials if creds else None)
    if client is None:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return client


def _not_found() -> JSONResponse:
    return JSONResponse(NOT_FOUND, status_code=404)


def _throttle(db: Session, client: Client, purpose: str, subjects: list[str]) -> JSONResponse | None:
    ok, retry_after = get_limiter().acquire(client.id, client.per_minute, cost=len(subjects))
    if ok:
        return None
    for s in subjects:
        audit.record_access(db, client_id=client.id, purpose=purpose, subject_ref=str(parse_ref(s)),
                            result="throttled")
    db.commit()
    return JSONResponse({"detail": "rate_limited"}, status_code=429,
                        headers={"Retry-After": str(retry_after)})


def _out(r: ResolveResult | None) -> ResolveOut | None:
    return None if r is None else ResolveOut(ref=r.ref, handle=r.handle, assurance=r.assurance,
                                             fresh_until=r.fresh_until)


@router.post("/resolve", response_model=ResolveOut, responses={404: {"description": "not_found"}})
def resolve_one(body: ResolveIn, client: Client = Depends(authenticated_client),
                db: Session = Depends(get_db)):
    """Resolve one subject ref to the same person's identity in `to`."""
    if (throttled := _throttle(db, client, body.purpose, [body.from_])) is not None:
        return throttled
    result = resolve(db, client, from_ref=body.from_, to_provider=body.to, purpose=body.purpose,
                     min_assurance=body.min_assurance)
    db.commit()
    return _out(result) if result else _not_found()


@router.post("/resolve:batch", response_model=BatchOut, responses={404: {"description": "not_found"}})
def resolve_batch(body: BatchIn, client: Client = Depends(authenticated_client),
                  db: Session = Depends(get_db)):
    """Resolve up to 50 subjects; results are in request order, null for not found.

    Each subject counts against the quota. If the client may not resolve this pair/purpose at all,
    the whole request gets the uniform 404 (each subject is logged `denied`).
    """
    if (throttled := _throttle(db, client, body.purpose, body.subjects)) is not None:
        return throttled
    refs = [parse_ref(s) for s in body.subjects]
    registry = get_registry()
    if any(not registry.authorize(client, r.provider, body.to, body.purpose) for r in refs):
        for r in refs:
            audit.record_access(db, client_id=client.id, purpose=body.purpose, subject_ref=str(r),
                                result="denied")
        db.commit()
        return _not_found()
    results = [resolve(db, client, from_ref=s, to_provider=body.to, purpose=body.purpose,
                       min_assurance=body.min_assurance) for s in body.subjects]
    db.commit()
    return BatchOut(results=[_out(r) for r in results])
