"""The installed package must carry everything the server needs, and bad config must stop startup."""
from importlib.resources import files

import pytest

from openresolve.config import DEMO_CLIENTS_FILE, settings
from openresolve.services import policy


def test_demo_clients_file_is_a_package_resource():
    # Resolved through the installed package, so this also holds when run against a built wheel.
    # (The wheel itself is checked end to end by scripts/smoke_installed.sh in CI.)
    resource = files("openresolve") / "demo" / "clients.yaml"
    assert resource.is_file()
    assert str(DEMO_CLIENTS_FILE).endswith("demo/clients.yaml")


def test_production_refuses_the_demo_registry(monkeypatch):
    from openresolve.config import Settings, check_production_secrets
    for k, v in {"OPENRESOLVE_DEV_MODE": "0", "OPENRESOLVE_HMAC_KEY": "h", "OPENRESOLVE_SCIM_TOKEN": "s" * 32,
                 "OPENRESOLVE_ADMIN_TOKEN": "a" * 32,
                 "OPENRESOLVE_FERNET_KEY": "x2Vb5k3c3VJdE8n0Yp9cS1QwM3hYbG1uR0l4dE5jT2Q="}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("OPENRESOLVE_CLIENTS_FILE", raising=False)
    with pytest.raises(RuntimeError, match="OPENRESOLVE_CLIENTS_FILE"):
        check_production_secrets(Settings())
    monkeypatch.setenv("OPENRESOLVE_CLIENTS_FILE", "/srv/policy/clients.yaml")
    check_production_secrets(Settings())  # no error


def test_default_database_is_in_the_working_directory(monkeypatch):
    monkeypatch.delenv("OPENRESOLVE_DATABASE_URL", raising=False)
    from openresolve.config import Settings
    assert Settings().database_url == "sqlite:///./openresolve.db"


def test_missing_clients_file_stops_startup(monkeypatch, tmp_path):
    from openresolve.main import create_app
    monkeypatch.setattr(settings, "clients_file", tmp_path / "nope.yaml")
    policy.set_registry(None)
    try:
        with pytest.raises(FileNotFoundError):
            create_app(init=False)
    finally:
        policy.set_registry(None)
