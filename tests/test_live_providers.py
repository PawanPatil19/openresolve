"""Live provider clients against httpx.MockTransport (no network)."""
import json
from urllib.parse import parse_qs

import httpx
import pytest

from openresolve.providers import base
from openresolve.providers.base import UnconfiguredProvider, provider_mode, set_providers
from openresolve.providers.http import ConfigError, ProviderError
from openresolve.providers.live_github import GitHubProvider, graphql_url
from openresolve.providers.live_google import GoogleWorkspaceProvider
from openresolve.providers.live_microsoft import MicrosoftEntraProvider
from openresolve.providers.live_slack import SlackProvider


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


class Sleeps(list):
    def __call__(self, s):
        self.append(s)


# ------------------------------------------------------------------------------------- GitHub

def gh_handler(members_pages, saml_pages, seen=None):
    def handler(req: httpx.Request):
        if seen is not None:
            seen.append(req)
        assert req.headers["Authorization"] == "Bearer ghp_test"
        body = json.loads(req.content)
        cursor = body["variables"]["cursor"]
        idx = int(cursor) if cursor else 0
        if "membersWithRole" in body["query"]:
            nodes, more = members_pages[idx], idx + 1 < len(members_pages)
            org = {"membersWithRole": {"nodes": nodes,
                                       "pageInfo": {"hasNextPage": more, "endCursor": str(idx + 1) if more else None}}}
        else:
            if saml_pages is None:
                org = {"samlIdentityProvider": None}
            else:
                nodes, more = saml_pages[idx], idx + 1 < len(saml_pages)
                org = {"samlIdentityProvider": {"externalIdentities": {
                    "nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": str(idx + 1) if more else None}}}}
        return httpx.Response(200, json={"data": {"organization": org}})
    return handler


def test_github_paginates_maps_ids_and_saml():
    members = [[{"__typename": "User", "databaseId": 1001, "login": "alicec", "name": "Alice Chen"},
                {"__typename": "User", "databaseId": 1002, "login": "bmartinez", "name": None}],
               [{"__typename": "User", "databaseId": 1900, "login": "acme-ci[bot]", "name": "CI"},
                {"__typename": "Bot", "databaseId": 1901, "login": "deployer", "name": ""}]]
    saml = [[{"samlIdentity": {"nameId": "00u1alice"}, "user": {"databaseId": 1001, "login": "alicec"}}],
            [{"samlIdentity": {"nameId": "00u-orphan"}, "user": None}]]
    seen = []
    p = GitHubProvider("acme", "ghp_test", "https://api.github.com",
                       client=mock_client(gh_handler(members, saml, seen)))
    recs = {r.external_id: r for r in p.list_accounts()}
    assert set(recs) == {"1001", "1002", "1900", "1901"}
    assert recs["1001"].handle == "alicec" and recs["1001"].saml_name_id == "00u1alice"
    assert recs["1001"].display_name == "Alice Chen" and recs["1001"].verified_email is None
    assert recs["1002"].saml_name_id is None and recs["1002"].display_name == ""
    assert recs["1900"].is_bot and recs["1901"].is_bot and not recs["1001"].is_bot
    assert all(r.tenant == "acme" and r.provider == "github" for r in recs.values())
    assert len(seen) == 4 and all(str(r.url) == "https://api.github.com/graphql" for r in seen)


def test_github_no_saml_provider_is_fine():
    members = [[{"__typename": "User", "databaseId": 7, "login": "x", "name": "X"}]]
    p = GitHubProvider("acme", "ghp_test", client=mock_client(gh_handler(members, None)))
    (rec,) = p.list_accounts()
    assert rec.external_id == "7" and rec.saml_name_id is None


@pytest.mark.parametrize("api_url,expected", [
    ("https://api.github.com", "https://api.github.com/graphql"),
    ("https://api.github.com/", "https://api.github.com/graphql"),
    ("https://ghe.acme.example/api/v3", "https://ghe.acme.example/api/graphql"),
    ("https://ghe.acme.example/api", "https://ghe.acme.example/api/graphql"),
])
def test_github_graphql_url(api_url, expected):
    assert graphql_url(api_url) == expected


def test_github_ghes_requests_go_to_api_graphql():
    urls = []
    members = [[{"__typename": "User", "databaseId": 1, "login": "a", "name": "A"}]]
    p = GitHubProvider("acme", "ghp_test", "https://ghe.acme.example/api",
                       client=mock_client(gh_handler(members, None, urls)))
    p.list_accounts()
    assert {str(r.url) for r in urls} == {"https://ghe.acme.example/api/graphql"}


def test_github_graphql_errors_raise():
    def handler(req):
        return httpx.Response(200, json={"data": {"organization": None},
                                         "errors": [{"type": "FORBIDDEN", "message": "Resource not accessible"}]})
    with pytest.raises(ProviderError, match="Resource not accessible"):
        GitHubProvider("acme", "ghp_test", client=mock_client(handler)).list_accounts()


def test_github_http_error_and_rate_limit_retry():
    calls, sleeps = [], Sleeps()

    def handler(req):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(401, json={"message": "Bad credentials"})
    with pytest.raises(ProviderError, match="HTTP 401"):
        GitHubProvider("acme", "ghp_test", client=mock_client(handler), sleep=sleeps).list_accounts()
    assert sleeps == [3.0]


# -------------------------------------------------------------------------------------- Slack

def slack_users():
    return [
        {"id": "U1", "team_id": "T0ACME", "name": "alice", "profile": {"email": "alice@acme.example",
                                                                       "real_name": "Alice Chen"}},
        {"id": "U2", "team_id": "T0ACME", "name": "guest", "is_restricted": True,
         "profile": {"email": "g@agency.example", "real_name": "Guest"}},
        {"id": "U3", "team_id": "T0ACME", "name": "sc-guest", "is_ultra_restricted": True,
         "profile": {"email": "s@agency.example"}},
        {"id": "U4", "team_id": "T0OTHER", "name": "connect", "profile": {"email": "c@other.example"}},
        {"id": "U5", "team_id": "T0ACME", "name": "stranger", "is_stranger": True,
         "profile": {"email": "x@else.example"}},
        {"id": "B1", "team_id": "T0ACME", "name": "deploybot", "is_bot": True, "profile": {}},
        {"id": "USLACKBOT", "team_id": "T0ACME", "name": "slackbot", "profile": {}},
        {"id": "U6", "team_id": "T0ACME", "name": "former", "deleted": True,
         "profile": {"email": "former@acme.example"}},
    ]


def test_slack_pagination_mapping_guests_bots_deleted():
    users, reqs = slack_users(), []

    def handler(req: httpx.Request):
        reqs.append(req)
        assert req.headers["Authorization"] == "Bearer xoxb-test"
        q = parse_qs(req.url.query.decode())
        assert q["limit"] == ["200"] and q["team_id"] == ["T0ACME"]
        start = int(q.get("cursor", ["0"])[0])
        page = users[start:start + 3]
        nxt = str(start + 3) if start + 3 < len(users) else ""
        return httpx.Response(200, json={"ok": True, "members": page, "response_metadata": {"next_cursor": nxt}})

    p = SlackProvider("T0ACME", "xoxb-test", "https://slack.example/api", client=mock_client(handler))
    recs = {r.external_id: r for r in p.list_accounts()}
    assert len(reqs) == 3 and str(reqs[0].url).startswith("https://slack.example/api/users.list")
    assert recs["U1"].verified_email == "alice@acme.example" and recs["U1"].display_name == "Alice Chen"
    assert recs["U1"].handle == "alice" and recs["U1"].tenant == "T0ACME"
    for guest in ("U2", "U3", "U4", "U5"):  # kept, but their email is not trusted
        assert recs[guest].verified_email is None and not recs[guest].deleted
    assert recs["B1"].is_bot and recs["USLACKBOT"].is_bot and not recs["U1"].is_bot
    assert recs["U6"].deleted


def test_slack_429_retry_after_then_success():
    sleeps, calls = Sleeps(), []

    def handler(req):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json={"ok": True, "members": [{"id": "U1", "name": "a", "profile": {}}],
                                         "response_metadata": {"next_cursor": ""}})
    (rec,) = SlackProvider("T0ACME", "xoxb-test", client=mock_client(handler), sleep=sleeps).list_accounts()
    assert rec.external_id == "U1" and sleeps == [7.0, 7.0]


def test_slack_429_gives_up_eventually():
    sleeps = Sleeps()
    p = SlackProvider("T0ACME", "xoxb-test", client=mock_client(lambda r: httpx.Response(429)), sleep=sleeps)
    with pytest.raises(ProviderError, match="HTTP 429"):
        p.list_accounts()
    assert len(sleeps) == 5


def test_slack_ok_false_is_error_even_mid_pagination():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(200, json={"ok": True, "members": [{"id": "U1", "name": "a"}],
                                             "response_metadata": {"next_cursor": "c2"}})
        return httpx.Response(200, json={"ok": False, "error": "invalid_auth"})
    with pytest.raises(ProviderError, match="invalid_auth"):
        SlackProvider("T0ACME", "xoxb-test", client=mock_client(handler)).list_accounts()


def test_network_error_becomes_provider_error():
    def handler(req):
        raise httpx.ConnectError("boom", request=req)
    with pytest.raises(ProviderError, match="ConnectError"):
        SlackProvider("T0ACME", "xoxb-test", client=mock_client(handler)).list_accounts()


# ------------------------------------------------------------------------------------- Google

def test_google_pagination_and_mapping():
    pages = {
        None: {"users": [{"id": "108400000000000000001", "primaryEmail": "alice@acme.example",
                          "name": {"fullName": "Alice Chen"}, "suspended": False}],
               "nextPageToken": "p2"},
        "p2": {"users": [{"id": "108400000000000000002", "primaryEmail": "bob@acme.example",
                          "name": {"fullName": "Bob M"}, "suspended": True},
                         {"id": "108400000000000000003", "primaryEmail": "old@acme.example", "archived": True}]},
    }
    reqs = []

    def handler(req: httpx.Request):
        reqs.append(req)
        assert req.headers["Authorization"] == "Bearer ya29.test"
        assert req.url.host == "admin.googleapis.com" and req.url.path == "/admin/directory/v1/users"
        q = parse_qs(req.url.query.decode())
        assert q["customer"] == ["my_customer"] and q["maxResults"] == ["500"]
        return httpx.Response(200, json=pages[q.get("pageToken", [None])[0]])

    recs = GoogleWorkspaceProvider("acme.example", "ya29.test", client=mock_client(handler)).list_accounts()
    assert len(reqs) == 2 and [r.external_id for r in recs] == ["108400000000000000001", "108400000000000000002",
                                                                 "108400000000000000003"]
    a = recs[0]
    assert (a.provider, a.tenant, a.handle, a.verified_email, a.display_name) == (
        "google", "acme.example", "alice@acme.example", "alice@acme.example", "Alice Chen")
    # suspended / archived are kept as live accounts: only absence means deleted
    assert not any(r.deleted for r in recs)


def test_google_403_raises():
    p = GoogleWorkspaceProvider("acme.example", "ya29.test",
                                client=mock_client(lambda r: httpx.Response(403, json={"error": {"code": 403}})))
    with pytest.raises(ProviderError, match="HTTP 403"):
        p.list_accounts()


# ---------------------------------------------------------------------------------- Microsoft

TENANT = "11111111-2222-3333-4444-555555555555"


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def ms_handler(state):
    def handler(req: httpx.Request):
        if req.url.host == "login.microsoftonline.com":
            assert req.url.path == f"/{TENANT}/oauth2/v2.0/token"
            form = parse_qs(req.content.decode())
            assert form["grant_type"] == ["client_credentials"] and form["client_id"] == ["cid"]
            assert form["scope"] == ["https://graph.microsoft.com/.default"] and form["client_secret"] == ["sec"]
            state["tokens"] += 1
            return httpx.Response(200, json={"access_token": f"tok{state['tokens']}", "expires_in": 3600})
        assert req.headers["Authorization"] == f"Bearer tok{state['tokens']}"
        state["graph"].append(req)
        if "$skiptoken" in str(req.url):
            return httpx.Response(200, json={"value": [
                {"id": "obj-3", "userPrincipalName": "sam_agency.example#EXT#@acme.onmicrosoft.com",
                 "mail": "sam@agency.example", "displayName": "Sam", "userType": "Guest", "accountEnabled": True}]})
        q = parse_qs(req.url.query.decode())
        assert q["$select"] == ["id,userPrincipalName,mail,displayName,accountEnabled,userType"]
        return httpx.Response(200, json={
            "value": [{"id": "obj-1", "userPrincipalName": "alice@acme.example", "mail": "alice@acme.example",
                       "displayName": "Alice Chen", "userType": "Member", "accountEnabled": True},
                      {"id": "obj-2", "userPrincipalName": "kofi@acme.example", "mail": None,
                       "displayName": "Kofi", "userType": "Member", "accountEnabled": False}],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$select=id&$skiptoken=abc"})
    return handler


def test_microsoft_pagination_mapping_and_guest_email():
    state = {"tokens": 0, "graph": []}
    p = MicrosoftEntraProvider(TENANT, "cid", "sec", "https://graph.microsoft.com/v1.0",
                               client=mock_client(ms_handler(state)))
    recs = {r.external_id: r for r in p.list_accounts()}
    assert len(state["graph"]) == 2 and state["tokens"] == 1
    assert recs["obj-1"].verified_email == "alice@acme.example" and recs["obj-1"].handle == "alice@acme.example"
    assert recs["obj-1"].provider == "microsoft" and recs["obj-1"].tenant == TENANT
    assert recs["obj-2"].verified_email is None and not recs["obj-2"].deleted  # disabled is not deleted
    assert recs["obj-3"].verified_email is None  # guest mail is not authoritative


def test_microsoft_external_member_email_not_trusted():
    """A B2B guest converted to userType=Member keeps a #EXT# UPN and a home-org mail: never A3 email."""
    def handler(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        return httpx.Response(200, json={"value": [
            {"id": "o-ext", "userPrincipalName": "alice_acme.example#EXT#@partner.onmicrosoft.com",
             "mail": "alice@acme.example", "userType": "Member"},
            {"id": "o-mem", "userPrincipalName": "bob@acme.example", "mail": "bob@acme.example",
             "userType": "Member"}]})
    provider = MicrosoftEntraProvider(TENANT, "cid", "sec", client=mock_client(handler))
    recs = {r.external_id: r for r in provider.list_accounts()}
    assert recs["o-ext"].verified_email is None
    assert recs["o-mem"].verified_email == "bob@acme.example"


def test_microsoft_token_cached_until_expiry():
    state, clock = {"tokens": 0, "graph": []}, FakeClock()
    p = MicrosoftEntraProvider(TENANT, "cid", "sec", client=mock_client(ms_handler(state)), clock=clock)
    p.list_accounts()
    p.list_accounts()
    assert state["tokens"] == 1
    clock.t += 3600 - 61  # still inside the (expiry - skew) window
    p.list_accounts()
    assert state["tokens"] == 1
    clock.t += 2
    p.list_accounts()
    assert state["tokens"] == 2


def test_microsoft_401_refreshes_token_once():
    state = {"tokens": 0, "fails": 1}

    def handler(req):
        if req.url.host == "login.microsoftonline.com":
            state["tokens"] += 1
            return httpx.Response(200, json={"access_token": f"tok{state['tokens']}", "expires_in": 3600})
        if state["fails"]:
            state["fails"] -= 1
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken"}})
        return httpx.Response(200, json={"value": [{"id": "o1", "userPrincipalName": "a@x", "userType": "Member"}]})
    (rec,) = MicrosoftEntraProvider(TENANT, "cid", "sec", client=mock_client(handler)).list_accounts()
    assert rec.external_id == "o1" and state["tokens"] == 2


def test_microsoft_token_failure_and_foreign_next_link():
    bad = mock_client(lambda r: httpx.Response(400, json={"error": "invalid_client"}))
    with pytest.raises(ProviderError, match="HTTP 400"):
        MicrosoftEntraProvider(TENANT, "cid", "sec", client=bad).list_accounts()

    def handler(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        return httpx.Response(200, json={"value": [], "@odata.nextLink": "https://evil.example/users?x=1"})
    with pytest.raises(ProviderError, match="outside the Graph endpoint"):
        MicrosoftEntraProvider(TENANT, "cid", "sec", client=mock_client(handler)).list_accounts()


@pytest.mark.parametrize("name", ["github", "slack", "google", "microsoft"])
def test_listing_without_its_list_is_an_error_not_an_empty_directory(name):
    """A 200 with the list missing (proxy, API change) must abort, not read as 'every account deleted'."""
    def handler(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        if name == "github":
            return httpx.Response(200, json={"data": {"organization": {"membersWithRole": None}}})
        return httpx.Response(200, json={"ok": True} if name == "slack" else {})
    p = {"github": lambda c: GitHubProvider("acme", "ghp_test", client=c),
         "slack": lambda c: SlackProvider("T0ACME", "xoxb-test", client=c),
         "google": lambda c: GoogleWorkspaceProvider("acme.example", "ya29.test", client=c),
         "microsoft": lambda c: MicrosoftEntraProvider(TENANT, "cid", "sec", client=c)}[name](mock_client(handler))
    with pytest.raises(ProviderError):
        p.list_accounts()


def test_microsoft_graph_429_retry():
    sleeps, calls = Sleeps(), []

    def handler(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "2"})
        return httpx.Response(200, json={"value": [{"id": "o1", "userPrincipalName": "a@x"}]})
    recs = MicrosoftEntraProvider(TENANT, "cid", "sec", client=mock_client(handler), sleep=sleeps).list_accounts()
    assert len(recs) == 1 and sleeps == [2.0]


# ----------------------------------------------------------------------------------- registry

@pytest.fixture
def registry_env(monkeypatch):
    from openresolve.config import settings
    for n in base.PROVIDER_NAMES:
        monkeypatch.delenv(f"OPENRESOLVE_PROVIDER_MODE_{n.upper()}", raising=False)
    monkeypatch.setattr(settings, "provider_mode", "mock")
    monkeypatch.setattr(settings, "enabled_providers", list(base.PROVIDER_NAMES))
    yield settings
    set_providers(None)


def test_registry_mock_default(registry_env):
    from openresolve.providers.mock_github import MockGitHubProvider
    from openresolve.providers.mock_google import MockGoogleProvider
    from openresolve.providers.mock_microsoft import MockMicrosoftProvider
    from openresolve.providers.mock_slack import MockSlackProvider
    provs = base._default_providers()
    assert list(provs) == ["github", "slack", "google", "microsoft"]
    assert isinstance(provs["github"], MockGitHubProvider) and isinstance(provs["slack"], MockSlackProvider)
    assert isinstance(provs["google"], MockGoogleProvider) and isinstance(provs["microsoft"], MockMicrosoftProvider)
    assert provs["google"].tenant == registry_env.google_tenant


def test_registry_live_and_per_provider_override(registry_env, monkeypatch):
    monkeypatch.setattr(registry_env, "enabled_providers", ["github", "slack"])
    monkeypatch.setattr(registry_env, "slack_bot_token", "xoxb-1")
    monkeypatch.setenv("OPENRESOLVE_PROVIDER_MODE_SLACK", "live")
    provs = base._default_providers()
    assert provider_mode("slack") == "live" and provider_mode("github") == "mock"
    assert isinstance(provs["slack"], SlackProvider) and type(provs["github"]).__name__ == "MockGitHubProvider"


def test_registry_live_missing_credentials_raises_config_error_at_sync(registry_env, monkeypatch):
    monkeypatch.setattr(registry_env, "provider_mode", "live")
    monkeypatch.setattr(registry_env, "github_token", "")
    monkeypatch.setattr(registry_env, "microsoft_client_secret", "")
    monkeypatch.setattr(registry_env, "microsoft_client_id", "cid")
    provs = base._default_providers()  # building never fails; syncing does
    assert isinstance(provs["github"], UnconfiguredProvider)
    with pytest.raises(ConfigError, match="OPENRESOLVE_GITHUB_TOKEN"):
        provs["github"].list_accounts()
    with pytest.raises(ConfigError, match="OPENRESOLVE_MICROSOFT_CLIENT_SECRET"):
        provs["microsoft"].list_accounts()


def test_registry_live_builds_clients_when_configured(registry_env, monkeypatch):
    s = registry_env
    monkeypatch.setattr(s, "provider_mode", "live")
    for attr, val in [("github_token", "g"), ("slack_bot_token", "s"), ("google_directory_token", "t"),
                      ("microsoft_client_id", "c"), ("microsoft_client_secret", "x"),
                      ("github_api_url", "https://ghe.acme.example/api/v3")]:
        monkeypatch.setattr(s, attr, val)
    provs = base._default_providers()
    assert isinstance(provs["github"], GitHubProvider) and provs["github"].url == "https://ghe.acme.example/api/graphql"
    assert isinstance(provs["google"], GoogleWorkspaceProvider) and provs["google"].tenant == s.google_tenant
    assert isinstance(provs["microsoft"], MicrosoftEntraProvider) and provs["microsoft"].tenant == s.microsoft_tenant


def test_registry_rejects_unknown_provider_and_mode(registry_env, monkeypatch):
    monkeypatch.setattr(registry_env, "enabled_providers", ["gitlab"])
    with pytest.raises(ConfigError, match="gitlab"):
        base._default_providers()
    monkeypatch.setattr(registry_env, "enabled_providers", ["slack"])
    monkeypatch.setenv("OPENRESOLVE_PROVIDER_MODE_SLACK", "real")
    with pytest.raises(ConfigError, match="OPENRESOLVE_PROVIDER_MODE_SLACK"):
        base._default_providers()
