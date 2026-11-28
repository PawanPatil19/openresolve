"""Loader for the mock company in ``fixtures.json`` (IdP users + GitHub, Slack, Google, Microsoft accounts)."""
import json
from functools import lru_cache
from pathlib import Path

FIXTURE_PATH = Path(__file__).with_name("fixtures.json")


@lru_cache(maxsize=1)
def load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text())
