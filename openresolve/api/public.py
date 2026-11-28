"""Shared pieces of the public `/v1` API: bearer auth, error models and documented error responses.

Everything here appears in the public OpenAPI spec (`docs/openapi.json`); admin, SCIM, `/me` and UI
routes are mounted with `include_in_schema=False` in `openresolve.main`.
"""
from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from openresolve.services import audit
from openresolve.services.policy import Client, get_registry
from openresolve.services.quotas import get_limiter

NOT_FOUND = {"detail": "not_found"}

bearer = HTTPBearer(
    auto_error=False,
    scheme_name="bearerAuth",
    description="A client's credential, sent as `Authorization: Bearer <token>`: either a workload OIDC token "
                "(for example a GitHub Actions OIDC token) that matches the client's `oidc` block, or a static "
                "token whose hash is in the client's `token_sha256`. Clients are registered in the server's "
                "clients file (`OPENRESOLVE_CLIENTS_FILE`).",
)


class ErrorOut(BaseModel):
    """Error body. `detail` is a fixed machine-readable code."""
    detail: str = Field(description="Error code: `unauthorized`, `not_found` or `rate_limited`.")


class UnauthorizedError(ErrorOut):
    model_config = ConfigDict(json_schema_extra={"examples": [{"detail": "unauthorized"}]})


class NotFoundError(ErrorOut):
    model_config = ConfigDict(json_schema_extra={"examples": [{"detail": "not_found"}]})


class RateLimitedError(ErrorOut):
    model_config = ConfigDict(json_schema_extra={"examples": [{"detail": "rate_limited"}]})


class ValidationIssue(BaseModel):
    loc: list[str | int] = Field(description="Where the problem is, e.g. `[\"body\", \"from\"]`.")
    msg: str
    type: str


class ValidationError(BaseModel):
    """FastAPI validation error body."""
    model_config = ConfigDict(json_schema_extra={"examples": [{"detail": [{
        "loc": ["body", "from"], "msg": "Value error, ref must be provider:tenant:external_id or "
                                       "provider:external_id", "type": "value_error"}]}]})
    detail: list[ValidationIssue]


UNAUTHORIZED_RESPONSE: dict[str, Any] = {
    "model": UnauthorizedError,
    "description": "Missing or unknown bearer token.",
    "headers": {"WWW-Authenticate": {"description": "`Bearer`", "schema": {"type": "string"}}},
}
NOT_FOUND_RESPONSE: dict[str, Any] = {
    "model": NotFoundError,
    "description": "Uniform not-found. Returned, with the identical body, when the subject is unknown, "
                   "unlinked, revoked, frozen, inactive, below the assurance floor, **or** when the client "
                   "is not permitted to make this call. Callers cannot tell these apart, so the API "
                   "cannot be used to enumerate the directory.",
}
RATE_LIMITED_RESPONSE: dict[str, Any] = {
    "model": RateLimitedError,
    "description": "Per-client quota (`quota.per_minute` in `clients.yaml`) exhausted.",
    "headers": {"Retry-After": {"description": "Seconds until the next unit of quota is available.",
                                "schema": {"type": "integer", "minimum": 1}}},
}
VALIDATION_RESPONSE: dict[str, Any] = {
    "model": ValidationError,
    "description": "Malformed request: bad ref, unknown field value, out-of-range parameter.",
}

PUBLIC_ERRORS: dict[int | str, dict[str, Any]] = {
    401: UNAUTHORIZED_RESPONSE,
    404: NOT_FOUND_RESPONSE,
    422: VALIDATION_RESPONSE,
    429: RATE_LIMITED_RESPONSE,
}


def authenticated_client(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Client:
    client = get_registry().authenticate(creds.credentials if creds else None)
    if client is None:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return client


def not_found() -> JSONResponse:
    return JSONResponse(NOT_FOUND, status_code=404)


def throttle(db: Session, client: Client, purpose: str, subjects: list[str], *,
             cost: int | None = None) -> JSONResponse | None:
    """Take `cost` (default: one per subject) quota units, or log each subject `throttled` and return a 429."""
    ok, retry_after = get_limiter().acquire(client.id, client.per_minute,
                                            cost=len(subjects) if cost is None else cost)
    if ok:
        return None
    for s in subjects:
        audit.record_access(db, client_id=client.id, purpose=purpose, subject_ref=s, result="throttled")
    db.commit()
    return JSONResponse({"detail": "rate_limited"}, status_code=429,
                        headers={"Retry-After": str(retry_after)})
