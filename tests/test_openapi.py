"""The committed public spec (docs/openapi.json) must match the app and expose only /v1."""
import json
from pathlib import Path

from openresolve.main import create_app

SPEC_FILE = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"


def _spec() -> dict:
    return create_app(init=False).openapi()


def test_committed_spec_is_up_to_date():
    expected = json.dumps(_spec(), indent=2, ensure_ascii=False) + "\n"
    assert SPEC_FILE.read_text() == expected, \
        "docs/openapi.json is out of date: run `python scripts/export_openapi.py`"


def test_only_public_paths():
    paths = set(_spec()["paths"])
    assert paths == {"/v1/resolve", "/v1/resolve:batch", "/v1/events"}
    for internal in ("/admin", "/scim", "/me", "/healthz"):
        assert not any(p.startswith(internal) for p in paths), internal


def test_metadata_and_security():
    spec = _spec()
    from openresolve._version import __version__
    assert spec["info"]["title"] == "OpenResolve"
    assert spec["info"]["version"] == __version__
    assert spec["info"]["license"]["name"] == "Apache-2.0"
    assert "agent" not in spec["info"]["description"].lower()
    scheme = spec["components"]["securitySchemes"]["bearerAuth"]
    assert (scheme["type"], scheme["scheme"]) == ("http", "bearer")
    assert {t["name"] for t in spec["tags"]} == {"Resolve", "Events"}


def test_every_operation_documents_errors():
    for path, ops in _spec()["paths"].items():
        for method, op in ops.items():
            assert op["security"] == [{"bearerAuth": []}], (path, method)
            assert op["summary"] and op["description"], (path, method)
            assert {"200", "401", "404", "422", "429"} <= set(op["responses"]), (path, method)
            assert "Retry-After" in op["responses"]["429"]["headers"], (path, method)


def test_internal_routes_still_work(client):
    assert client.get("/healthz").json() == {"ok": True}
    assert client.get("/admin/api/people").status_code == 401
    assert client.get("/scim/v2/Users/x").status_code == 401
