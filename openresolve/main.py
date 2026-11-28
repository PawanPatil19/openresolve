from fastapi import FastAPI

from openresolve._version import __version__
from openresolve.config import check_production_secrets, settings
from openresolve.db import init_db

DESCRIPTION = """\
**OpenResolve** is a standard identity resolution API: given a person's account in one tool,
it returns the same person's account in another (for example GitHub user `12345` → Slack user
`U0ALICE`).

Answers come from IdP-sourced people linked on **immutable provider ids**, each link carrying an
**assurance level** (A3 provider-asserted, A2 self-claimed via OAuth, A1 admin-linked). Every call is
**purpose-scoped, quota-limited and audited**, and every miss or denial returns the same
`404 {"detail":"not_found"}`.

Use it over HTTP, or from Python with the `openresolve` package (until it is on PyPI:
`pip install "openresolve @ git+https://github.com/PawanPatil19/openresolve"`):
`Client(...).resolve("github:12345", to="slack")`.

This spec covers the public `/v1` API only. The SCIM, admin, `/me` and console routes are
internal and are not part of it.
"""

TAGS = [
    {"name": "Resolve", "description": "Map an account in one provider to the same person's account in another."},
    {"name": "Events", "description": "Feed of link changes (linked, revoked, deprovisioned) for cache invalidation."},
]


def create_app(*, init: bool = True) -> FastAPI:
    check_production_secrets(settings)
    # Load the client registry now, so a missing or invalid clients file stops startup
    # instead of turning every /v1 call into a 500 while /healthz still says ok.
    from openresolve.services.policy import check_registry_for_production, get_registry
    check_registry_for_production(get_registry())
    if init:
        init_db()
    app = FastAPI(
        title="OpenResolve",
        version=__version__,
        summary="Standard identity resolution API: who is this person in that tool?",
        description=DESCRIPTION,
        license_info={"name": "Apache-2.0", "identifier": "Apache-2.0"},
        openapi_tags=TAGS,
    )

    from openresolve.api import admin, events, me, resolve, scim, selfservice
    from openresolve.ui import routes as ui

    # Public API: the only routes in the OpenAPI spec (docs/openapi.json, /docs).
    app.include_router(resolve.router)
    app.include_router(events.router)
    # Internal surfaces: they work as before but are excluded from the public spec.
    app.include_router(scim.router, include_in_schema=False)
    app.include_router(admin.router, include_in_schema=False)
    app.include_router(me.router, include_in_schema=False)  # person SSO session gates /me and /me/link/*
    app.include_router(selfservice.router, include_in_schema=False)
    app.include_router(ui.router, include_in_schema=False)
    ui.mount_static(app)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

    return app


app = create_app()
