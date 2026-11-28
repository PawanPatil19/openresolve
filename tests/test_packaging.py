"""The installed package must carry everything the server needs, and bad config must stop startup."""
import tomllib
from pathlib import Path

import pytest

from openresolve.config import DEMO_CLIENTS_FILE, settings
from openresolve.services import policy

ROOT = Path(__file__).resolve().parent.parent


def test_demo_clients_file_ships_inside_the_package():
    assert DEMO_CLIENTS_FILE.is_file()
    assert DEMO_CLIENTS_FILE.is_relative_to(ROOT / "openresolve")
    pkg_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]
    assert "demo/*.yaml" in pkg_data["openresolve"]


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
