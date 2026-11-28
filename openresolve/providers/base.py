"""Provider interface + registry.

A provider lists the accounts it currently knows about in one tenant (GitHub org, Slack team, Google
Workspace domain, Entra tenant). Mock providers (``mock_*``, fed by ``fixtures.json``) serve local dev
and tests; live API clients (``live_*``) implement the same protocol.

Registry: ``settings.enabled_providers`` (``OPENRESOLVE_PROVIDERS``) picks the providers and
``settings.provider_mode`` (``OPENRESOLVE_PROVIDER_MODE``: ``mock`` | ``live``) picks the implementation.
Each provider can be overridden on its own with ``OPENRESOLVE_PROVIDER_MODE_<NAME>`` (e.g.
``OPENRESOLVE_PROVIDER_MODE_SLACK=live`` while GitHub stays on the mock). A live provider with missing
credentials is still registered, but its ``list_accounts`` raises ``ConfigError`` naming the env var,
so the failure surfaces at sync time for that provider only.
"""
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class ProviderAccountRecord:
    provider: str
    tenant: str
    external_id: str                 # immutable provider id (GitHub node/database id, Slack user id)
    handle: str                      # mutable login / handle
    verified_email: str | None = None  # provider-verified email (Slack: IdP-managed profile email)
    saml_name_id: str | None = None    # GitHub SAML external identity NameID, if the org uses SAML SSO
    display_name: str = ""
    is_bot: bool = False
    deleted: bool = False


@runtime_checkable
class Provider(Protocol):
    name: str
    tenant: str

    def list_accounts(self) -> list[ProviderAccountRecord]: ...


_registry: dict[str, Provider] | None = None


PROVIDER_NAMES = ("github", "slack", "google", "microsoft")
MODES = ("mock", "live")


class UnconfiguredProvider:
    """Placeholder for a live provider whose credentials are missing; fails loudly when synced."""

    def __init__(self, name: str, tenant: str, missing: list[str]):
        self.name, self.tenant, self.missing = name, tenant, missing

    def list_accounts(self) -> list[ProviderAccountRecord]:
        from openresolve.providers.http import ConfigError
        raise ConfigError(f"{self.name}: live mode needs {', '.join(self.missing)} to be set")


def _mock(name: str) -> Provider:
    if name == "github":
        from openresolve.providers.mock_github import MockGitHubProvider
        return MockGitHubProvider()
    if name == "slack":
        from openresolve.providers.mock_slack import MockSlackProvider
        return MockSlackProvider()
    if name == "google":
        from openresolve.providers.mock_google import MockGoogleProvider
        return MockGoogleProvider()
    from openresolve.providers.mock_microsoft import MockMicrosoftProvider
    return MockMicrosoftProvider()


def _live(name: str) -> Provider:
    from openresolve.config import settings

    def need(**env: str) -> list[str]:
        return [var for var, value in env.items() if not (value or "").strip()]

    s = settings
    if name == "github":
        missing = need(OPENRESOLVE_GITHUB_ORG=s.github_tenant, OPENRESOLVE_GITHUB_TOKEN=s.github_token)
        if missing:
            return UnconfiguredProvider(name, s.github_tenant, missing)
        from openresolve.providers.live_github import GitHubProvider
        return GitHubProvider(s.github_tenant, s.github_token, s.github_api_url)
    if name == "slack":
        missing = need(OPENRESOLVE_SLACK_TEAM=s.slack_tenant, OPENRESOLVE_SLACK_BOT_TOKEN=s.slack_bot_token)
        if missing:
            return UnconfiguredProvider(name, s.slack_tenant, missing)
        from openresolve.providers.live_slack import SlackProvider
        return SlackProvider(s.slack_tenant, s.slack_bot_token, s.slack_api_url)
    if name == "google":
        missing = need(OPENRESOLVE_GOOGLE_TENANT=s.google_tenant,
                       OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN=s.google_directory_token)
        if missing:
            return UnconfiguredProvider(name, s.google_tenant, missing)
        from openresolve.providers.live_google import GoogleWorkspaceProvider
        return GoogleWorkspaceProvider(s.google_tenant, s.google_directory_token)
    missing = need(OPENRESOLVE_MICROSOFT_TENANT=s.microsoft_tenant,
                   OPENRESOLVE_MICROSOFT_CLIENT_ID=s.microsoft_client_id,
                   OPENRESOLVE_MICROSOFT_CLIENT_SECRET=s.microsoft_client_secret)
    if missing:
        return UnconfiguredProvider(name, s.microsoft_tenant, missing)
    from openresolve.providers.live_microsoft import MicrosoftEntraProvider
    return MicrosoftEntraProvider(s.microsoft_tenant, s.microsoft_client_id, s.microsoft_client_secret,
                                  s.graph_api_url)


_FACTORIES: dict[str, Callable[[str], Provider]] = {"mock": _mock, "live": _live}


def provider_mode(name: str) -> str:
    """Effective mode for one provider: ``OPENRESOLVE_PROVIDER_MODE_<NAME>`` overrides ``settings.provider_mode``."""
    from openresolve.config import settings
    return (os.getenv(f"OPENRESOLVE_PROVIDER_MODE_{name.upper()}") or settings.provider_mode or "mock").strip().lower()


def mock_providers(names: list[str] | tuple[str, ...] = PROVIDER_NAMES) -> dict[str, Provider]:
    """Fixture-backed providers regardless of mode (seed/demo)."""
    return {n: _mock(n) for n in names}


def _default_providers() -> dict[str, Provider]:
    from openresolve.config import settings
    from openresolve.providers.http import ConfigError
    out: dict[str, Provider] = {}
    for name in settings.enabled_providers:
        name = name.strip().lower()
        if name not in PROVIDER_NAMES:
            raise ConfigError(f"OPENRESOLVE_PROVIDERS: unknown provider {name!r} (known: {', '.join(PROVIDER_NAMES)})")
        mode = provider_mode(name)
        if mode not in MODES:
            raise ConfigError(f"OPENRESOLVE_PROVIDER_MODE_{name.upper()} / OPENRESOLVE_PROVIDER_MODE: "
                              f"unknown mode {mode!r} (use 'mock' or 'live')")
        out[name] = _FACTORIES[mode](name)
    return out


def get_providers() -> dict[str, Provider]:
    """Return the active providers keyed by name (lazily built from settings; mocks by default)."""
    global _registry
    if _registry is None:
        _registry = _default_providers()
    return _registry


def set_providers(providers: dict[str, Provider] | None) -> None:
    """Replace the registry (tests inject fakes). ``None`` resets to the settings-driven default."""
    global _registry
    _registry = dict(providers) if providers is not None else None
