from fastapi import FastAPI

from openresolve.config import check_production_secrets, settings
from openresolve.db import init_db


def create_app(*, init: bool = True) -> FastAPI:
    check_production_secrets(settings)
    if init:
        init_db()
    app = FastAPI(title="OpenResolve", version="0.1.0",
                  description="Identity resolution for bots and AI agents.")

    from openresolve.api import admin, me, resolve, scim, selfservice
    from openresolve.ui import routes as ui

    app.include_router(resolve.router)
    app.include_router(scim.router)
    app.include_router(admin.router)
    app.include_router(me.router)  # person SSO session gates /me and /me/link/*
    app.include_router(selfservice.router)
    app.include_router(ui.router)
    ui.mount_static(app)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

    return app


app = create_app()
