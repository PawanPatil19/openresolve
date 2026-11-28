"""Hashed client tokens, and dev mode being opt-in."""
import pytest

from openresolve.config import Settings, settings
from openresolve.services.policy import (
    Client,
    ClientRegistry,
    StaticTokenAuthenticator,
    _parse_client,
    check_registry_for_production,
    hash_token,
)
from openresolve.tokens import new_token


def _client(**kw) -> Client:
    return Client(id=kw.pop("id", "c"), purposes=frozenset(["p"]), allow=frozenset([("github", "slack")]), **kw)


def test_dev_mode_is_off_unless_set(monkeypatch):
    monkeypatch.delenv("OPENRESOLVE_DEV_MODE", raising=False)
    assert Settings().dev_mode is False
    monkeypatch.setenv("OPENRESOLVE_DEV_MODE", "1")
    assert Settings().dev_mode is True


def test_hashed_token_authenticates_and_the_hash_itself_does_not():
    token = new_token()
    reg = ClientRegistry([_client(token_hashes=frozenset([hash_token(token)]))])
    assert reg.authenticate(token).id == "c"
    assert reg.authenticate(hash_token(token)) is None
    assert reg.authenticate("ors_wrong") is None


def test_two_hashes_allow_rotation():
    old, new = new_token(), new_token()
    reg = ClientRegistry([_client(token_hashes=frozenset([hash_token(old), hash_token(new)]))])
    assert reg.authenticate(old).id == "c" and reg.authenticate(new).id == "c"


def test_dev_tokens_only_accepted_in_dev_mode():
    clients = {"c": _client(dev_token="plain")}
    assert StaticTokenAuthenticator(clients, allow_dev_tokens=True).client_id_for("plain") == "c"
    assert StaticTokenAuthenticator(clients, allow_dev_tokens=False).client_id_for("plain") is None


def test_production_refuses_plain_dev_tokens(monkeypatch):
    monkeypatch.setattr(settings, "dev_mode", False)
    with pytest.raises(RuntimeError, match="plain-text dev_token"):
        check_registry_for_production(ClientRegistry([_client(dev_token="plain")]))
    check_registry_for_production(ClientRegistry([_client(token_hashes=frozenset([hash_token("x")]))]))


def test_token_sha256_parsing():
    h = hash_token("x")
    base = {"id": "c", "purposes": ["p"], "allow": [{"from": "github", "to": "slack"}]}
    assert _parse_client({**base, "token_sha256": h}).token_hashes == {h}
    assert _parse_client({**base, "token_sha256": [h, hash_token("y")]}).token_hashes == {h, hash_token("y")}
    for bad in ["not-a-hash", h.upper(), [h, 5], {"a": h}]:
        with pytest.raises(ValueError, match="token_sha256"):
            _parse_client({**base, "token_sha256": bad})


def test_new_token_shape():
    t = new_token()
    assert t.startswith("ors_") and len(t) > 40 and t != new_token()


def test_shared_token_between_clients_is_refused():
    h = frozenset([hash_token("same")])
    with pytest.raises(ValueError, match="share a token"):
        ClientRegistry([_client(id="a", token_hashes=h), _client(id="b", token_hashes=h)])
    with pytest.raises(ValueError, match="share a token"):
        ClientRegistry([_client(id="a", dev_token="x"), _client(id="b", dev_token="x")])


def test_bad_dev_token_and_empty_hash_list_are_refused():
    base = {"id": "c", "purposes": ["p"], "allow": [{"from": "github", "to": "slack"}]}
    with pytest.raises(ValueError, match="dev_token"):
        _parse_client({**base, "dev_token": 12345})
    with pytest.raises(ValueError, match="token_sha256"):
        _parse_client({**base, "token_sha256": []})
