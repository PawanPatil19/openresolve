import dataclasses
from pathlib import Path

import pytest

from openresolve.config import Settings, check_production_secrets


def test_dev_mode_allows_defaults():
    check_production_secrets(dataclasses.replace(Settings(), dev_mode=True))


def test_production_refuses_dev_defaults():
    with pytest.raises(RuntimeError, match="OPENRESOLVE_ADMIN_TOKEN"):
        check_production_secrets(dataclasses.replace(Settings(), dev_mode=False))


def test_production_accepts_real_secrets():
    s = dataclasses.replace(Settings(), dev_mode=False, hmac_key=b"k" * 32, scim_token="s" * 32,
                            admin_token="a" * 32, fernet_key="ZmVybmV0LWtleS1mb3ItdGVzdHMtMzItYnl0ZXMhISE=",
                            clients_file=Path("/srv/policy/clients.yaml"))
    check_production_secrets(s)


def test_production_refuses_short_admin_or_scim_token():
    s = dataclasses.replace(Settings(), dev_mode=False, hmac_key=b"k" * 32, scim_token="s" * 32,
                            admin_token="short", fernet_key="ZmVybmV0LWtleS1mb3ItdGVzdHMtMzItYnl0ZXMhISE=",
                            clients_file=Path("/srv/policy/clients.yaml"))
    with pytest.raises(RuntimeError, match="OPENRESOLVE_ADMIN_TOKEN \\(shorter"):
        check_production_secrets(s)
