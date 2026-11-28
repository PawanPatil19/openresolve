"""Resolve API: `POST /v1/resolve` and `POST /v1/resolve:batch`.

Not permitted and not found return the identical 404 body (anti-enumeration).
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from openresolve.api.public import PUBLIC_ERRORS, authenticated_client, not_found, throttle
from openresolve.db import get_db
from openresolve.services import audit
from openresolve.services.policy import Client, get_registry
from openresolve.services.resolver import ResolveResult, parse_ref, resolve

router = APIRouter(prefix="/v1", tags=["Resolve"], responses=PUBLIC_ERRORS)

MAX_BATCH = 50

_PROVIDER_PATTERN = r"^[a-z][a-z0-9_\-]{0,31}$"
_TO_DESC = "Target provider, e.g. `slack`, `github`, `google`, `microsoft`."
_PURPOSE_DESC = "Why you are resolving. Must be one of the client's `purposes` in `clients.yaml`; logged."
_MIN_DESC = ("Optional assurance floor for this request. It can raise the client's configured "
             "`min_assurance`, never lower it.")
_REF_DESC = ("Subject ref `provider:tenant:external_id` (e.g. `github:acme:12345`), or the short form "
             "`provider:external_id` which uses the server's default tenant for that provider.")
MinAssurance = Literal["A1", "A2", "A3"]


def _check_ref(v: str) -> str:
    parse_ref(v)  # ValueError -> 422
    return v


class ResolveIn(BaseModel):
    """Resolve one subject to the same person's account in another provider."""
    model_config = ConfigDict(populate_by_name=True, json_schema_extra={"examples": [
        {"from": "github:12345", "to": "slack", "purpose": "ci-failure-notification"},
        {"from": "github:acme:12345", "to": "slack", "purpose": "vuln-owner-lookup", "min_assurance": "A3"},
    ]})
    from_: str = Field(alias="from", max_length=300, description=_REF_DESC)
    to: str = Field(pattern=_PROVIDER_PATTERN, description=_TO_DESC)
    purpose: str = Field(min_length=1, max_length=128, description=_PURPOSE_DESC)
    min_assurance: MinAssurance | None = Field(default=None, description=_MIN_DESC)

    @field_validator("from_")
    @classmethod
    def _ref(cls, v: str) -> str:
        return _check_ref(v)


class BatchIn(BaseModel):
    """Resolve up to 50 subjects from the same request context."""
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"to": "slack", "purpose": "ci-failure-notification",
         "subjects": ["github:12345", "github:acme:67890"]},
    ]})
    to: str = Field(pattern=_PROVIDER_PATTERN, description=_TO_DESC)
    purpose: str = Field(min_length=1, max_length=128, description=_PURPOSE_DESC)
    min_assurance: MinAssurance | None = Field(default=None, description=_MIN_DESC)
    subjects: list[str] = Field(min_length=1, max_length=MAX_BATCH,
                                description=f"1 to {MAX_BATCH} subject refs (long or short form).")

    @field_validator("subjects")
    @classmethod
    def _refs(cls, v: list[str]) -> list[str]:
        return [_check_ref(s) for s in v]


class ResolveOut(BaseModel):
    """The person's account in the target provider."""
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"ref": "slack:T0ACME:U0ALICE", "handle": "alice", "email": None, "assurance": "A2",
         "fresh_until": "2026-11-28T12:15:00Z"},
    ]})
    ref: str = Field(description="Target account as `provider:tenant:external_id` (immutable id).")
    handle: str | None = Field(description="Cached display handle, such as a GitHub login or Slack username "
                                           "(mutable; never use it as a key). Never an email address: a "
                                           "handle that is an email (as for most `google` and "
                                           "`microsoft` accounts) is returned as `null`.")
    email: str | None = Field(default=None, description="The account's directory-verified email "
                                                         "(Google primary email; Entra mailbox of a member, "
                                                         "never a guest). Only for clients with "
                                                         "`email: true` in `clients.yaml`, and only when "
                                                         "sync has verified it; otherwise `null`.")
    assurance: str = Field(description="Weaker of the two links' assurance levels: `A1`, `A2` or `A3`.")
    fresh_until: str = Field(description="UTC timestamp (ISO 8601, `Z`). You may cache the answer until "
                                         "then; drop it earlier on a matching revocation event.")


class BatchOut(BaseModel):
    """Results in request order; `null` where the subject did not resolve."""
    model_config = ConfigDict(json_schema_extra={"examples": [
        {"results": [{"ref": "slack:T0ACME:U0ALICE", "handle": "alice", "email": None, "assurance": "A3",
                      "fresh_until": "2026-11-28T12:15:00Z"}, None]},
    ]})
    results: list[ResolveOut | None]


def _out(r: ResolveResult | None) -> ResolveOut | None:
    return None if r is None else ResolveOut(ref=r.ref, handle=r.handle, email=r.email,
                                             assurance=r.assurance, fresh_until=r.fresh_until)


@router.post("/resolve", response_model=ResolveOut, summary="Resolve one identity",
             response_description="The person's account in `to`.")
def resolve_one(body: ResolveIn, client: Client = Depends(authenticated_client),
                db: Session = Depends(get_db)):
    """Map a person's account in one provider to the same person's account in `to`.

    The answer comes from IdP-sourced people linked on immutable ids. If the person has several
    accounts in `to`, the highest-assurance, most recently verified one wins. Costs 1 quota unit
    and writes one `access_log` row (`hit`, `miss`, `denied` or `throttled`).
    """
    if (throttled := throttle(db, client, body.purpose, [str(parse_ref(body.from_))])) is not None:
        return throttled
    result = resolve(db, client, from_ref=body.from_, to_provider=body.to, purpose=body.purpose,
                     min_assurance=body.min_assurance)
    db.commit()
    return _out(result) if result else not_found()


@router.post("/resolve:batch", response_model=BatchOut, summary="Resolve up to 50 identities",
             response_description="One result per subject, in request order.")
def resolve_batch(body: BatchIn, client: Client = Depends(authenticated_client),
                  db: Session = Depends(get_db)):
    """Resolve up to 50 subjects; results are in request order, `null` for not found.

    Each subject costs 1 quota unit. If the client may not resolve this provider pair or purpose
    at all, the whole request gets the uniform 404 (each subject is logged `denied`).
    """
    refs = [parse_ref(s) for s in body.subjects]
    if (throttled := throttle(db, client, body.purpose, [str(r) for r in refs])) is not None:
        return throttled
    registry = get_registry()
    if any(not registry.authorize(client, r.provider, body.to, body.purpose) for r in refs):
        for r in refs:
            audit.record_access(db, client_id=client.id, purpose=body.purpose, subject_ref=str(r),
                                result="denied")
        db.commit()
        return not_found()
    results = [resolve(db, client, from_ref=s, to_provider=body.to, purpose=body.purpose,
                       min_assurance=body.min_assurance) for s in body.subjects]
    db.commit()
    return BatchOut(results=[_out(r) for r in results])
