"""Runtime settings. Everything is overridable via environment variables (prefix OPENRESOLVE_)."""
import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
# Demo client registry shipped inside the package, so an installed (non-checkout) server works out of the box.
# Real deployments point OPENRESOLVE_CLIENTS_FILE at their own reviewed file.
DEMO_CLIENTS_FILE = PACKAGE_DIR / "demo" / "clients.yaml"

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})


def env_bool(name: str, default: bool = False) -> bool:
    """Read a boolean env var: 1/true/yes/on or 0/false/no/off (any case). Unset or empty means `default`.

    Anything else raises ValueError, so a typo stops the server at startup instead of silently
    meaning "off".
    """
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ValueError(f"{name} must be one of 1/true/yes/on or 0/false/no/off, not {os.getenv(name)!r}")


@dataclass
class Settings:
    database_url: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_DATABASE_URL", "sqlite:///./openresolve.db")  # current directory
    )
    # Dev-only secrets. In production these come from KMS / a secret manager.
    hmac_key: bytes = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_HMAC_KEY", "dev-hmac-key-change-me").encode()
    )
    fernet_key: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_FERNET_KEY", "Y2hhbmdlLW1lLWRldi1rZXktMzItYnl0ZXMtbG9uZyE=")
    )
    clients_file: Path = field(
        default_factory=lambda: Path(os.getenv("OPENRESOLVE_CLIENTS_FILE", DEMO_CLIENTS_FILE))
    )
    idp_issuer: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_IDP_ISSUER", "https://idp.example.com"))
    scim_token: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_SCIM_TOKEN", "dev-scim-token"))
    admin_token: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_ADMIN_TOKEN", "dev-admin-token"))
    # Dev mode allows the public dev secrets, the demo client registry and plain `dev_token`s, and mounts the
    # dev login and stub link pages. Off unless OPENRESOLVE_DEV_MODE=1, so a server started with no settings
    # refuses to run with public secrets instead of quietly serving them.
    dev_mode: bool = field(default_factory=lambda: os.getenv("OPENRESOLVE_DEV_MODE", "0") == "1")
    resolve_ttl_seconds: int = 900  # consumers may cache <= 15 min
    # GET /v1/events only serves outbox rows at least this old. On Postgres a sequence id is allocated at
    # INSERT, so a row can become visible after a row with a larger id; a cursor `id > after` would skip it.
    # Waiting for rows to settle (transactions are assumed to commit within this window) closes that gap at
    # the cost of delivering events this much later. Tests set 0.
    events_settle_seconds: float = field(
        default_factory=lambda: float(os.getenv("OPENRESOLVE_EVENTS_SETTLE_SECONDS", "5"))
    )
    # Public base URL of this service (used to build OAuth/OIDC redirect URIs).
    base_url: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_BASE_URL", "http://localhost:8000"))

    # --- Person SSO (OIDC) in front of self-service linking -------------------------------------
    # When oidc_issuer is empty and dev_mode is on, a dev login page (pick a person) stands in for the IdP.
    oidc_issuer: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_OIDC_ISSUER", ""))
    oidc_client_id: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_OIDC_CLIENT_ID", ""))
    oidc_client_secret: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_OIDC_CLIENT_SECRET", ""))
    oidc_scopes: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_OIDC_SCOPES", "openid email profile"))
    # Which ID-token claim equals person.idp_subject (SCIM externalId). Okta: "sub"; some setups use "email".
    oidc_subject_claim: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_OIDC_SUBJECT_CLAIM", "sub"))
    # Only for a multi-tenant Entra issuer (/common, /organizations): the tenant ids (tid) allowed to sign in.
    # Empty (default) refuses such issuers; use a tenant-specific issuer instead.
    oidc_allowed_tenants: list[str] = field(
        default_factory=lambda: [
            t.strip() for t in os.getenv("OPENRESOLVE_OIDC_ALLOWED_TENANTS", "").split(",") if t.strip()
        ]
    )

    # --- Admin console SSO (same IdP as person SSO, redirect URI {base_url}/admin/callback) ----------
    # An admin is someone whose ID token lists admin_group in the admin_groups_claim claim, or whose IdP
    # subject (`sub`) or verified email is in admins. With neither set, admin SSO login is refused (503).
    admin_group: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_ADMIN_GROUP", "").strip())
    admin_groups_claim: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_ADMIN_GROUPS_CLAIM", "groups").strip() or "groups"
    )
    admins: list[str] = field(
        default_factory=lambda: [a.strip() for a in os.getenv("OPENRESOLVE_ADMINS", "").split(",") if a.strip()]
    )
    # Multi-tenant Entra issuer (/common, /organizations): tenant ids (tid) whose group claims and emails count
    # for admin access. Anyone can create a same-named group in their own tenant, so without this only `sub`
    # entries in OPENRESOLVE_ADMINS work with such an issuer.
    admin_tenants: list[str] = field(
        default_factory=lambda: [
            t.strip().lower() for t in os.getenv("OPENRESOLVE_ADMIN_TENANTS", "").split(",") if t.strip()
        ]
    )
    # The HTML token-paste login at /admin/login. On in dev mode; elsewhere only with this set to 1.
    # Bearer calls to /admin/api/* always accept the admin token (break-glass and automation).
    admin_token_login: bool = field(default_factory=lambda: os.getenv("OPENRESOLVE_ADMIN_TOKEN_LOGIN", "0") == "1")
    # Failed admin token attempts (console paste and /admin/api bearer) allowed per client IP per window.
    admin_login_max_failures: int = 10
    admin_login_window_seconds: int = 300

    # --- GitHub OAuth app for A2 self-claim --------------------------------------------------------
    github_oauth_client_id: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GITHUB_OAUTH_CLIENT_ID", ""))
    github_oauth_client_secret: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_GITHUB_OAUTH_CLIENT_SECRET", "")
    )

    # --- Provider syncers: "mock" (fixtures) or "live" (real APIs) --------------------------------
    provider_mode: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_PROVIDER_MODE", "mock"))
    github_api_url: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_GITHUB_API_URL", "https://api.github.com")
    )
    github_token: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GITHUB_TOKEN", ""))  # org read + SAML read
    slack_api_url: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_SLACK_API_URL", "https://slack.com/api"))
    # users:read, users:read.email
    slack_bot_token: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_SLACK_BOT_TOKEN", ""))
    # Trust Slack profile emails for A3 auto-links. Turn on only when Slack is provisioned from your IdP
    # (SAML SSO + SCIM), so members cannot change their own email. Off: an email match is only an A0
    # suggestion for an admin to review.
    slack_emails_from_idp: bool = field(default_factory=lambda: env_bool("OPENRESOLVE_SLACK_EMAILS_FROM_IDP"))

    # --- Google (Workspace + Gmail) and Microsoft (Entra ID + Outlook/M365) --------------------------
    # Tenants: Workspace primary domain ("consumer" for personal Gmail); Entra tenant id (GUID).
    google_tenant: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GOOGLE_TENANT", "acme.com"))
    microsoft_tenant: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_MICROSOFT_TENANT", "00000000-0000-0000-0000-00000000acme")
    )
    google_oauth_client_id: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GOOGLE_OAUTH_CLIENT_ID", ""))
    google_oauth_client_secret: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_GOOGLE_OAUTH_CLIENT_SECRET", "")
    )
    # Admin SDK, admin.directory.user.readonly
    google_directory_token: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GOOGLE_DIRECTORY_TOKEN", ""))
    # used for Graph sync + OAuth link
    microsoft_client_id: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_MICROSOFT_CLIENT_ID", ""))
    microsoft_client_secret: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_MICROSOFT_CLIENT_SECRET", ""))
    graph_api_url: str = field(
        default_factory=lambda: os.getenv("OPENRESOLVE_GRAPH_API_URL", "https://graph.microsoft.com/v1.0")
    )
    # Comma-separated providers to sync.
    enabled_providers: list[str] = field(
        default_factory=lambda: [
            p.strip()
            for p in os.getenv("OPENRESOLVE_PROVIDERS", "github,slack,google,microsoft").split(",")
            if p.strip()
        ]
    )

    github_tenant: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_GITHUB_ORG", "acme"))
    slack_tenant: str = field(default_factory=lambda: os.getenv("OPENRESOLVE_SLACK_TEAM", "T0ACME"))


MIN_SECRET_TOKEN_LENGTH = 32

DEV_DEFAULTS = {
    "OPENRESOLVE_HMAC_KEY": "dev-hmac-key-change-me",
    "OPENRESOLVE_FERNET_KEY": "Y2hhbmdlLW1lLWRldi1rZXktMzItYnl0ZXMtbG9uZyE=",
    "OPENRESOLVE_SCIM_TOKEN": "dev-scim-token",
    "OPENRESOLVE_ADMIN_TOKEN": "dev-admin-token",
}


def check_production_secrets(s: "Settings") -> None:
    """Refuse to start outside dev mode while any secret still has its public dev default.

    Dev mode is off by default, so this runs unless OPENRESOLVE_DEV_MODE=1 is set explicitly.
    """
    if s.dev_mode:
        return
    current = {"OPENRESOLVE_HMAC_KEY": s.hmac_key.decode(), "OPENRESOLVE_FERNET_KEY": s.fernet_key,
               "OPENRESOLVE_SCIM_TOKEN": s.scim_token, "OPENRESOLVE_ADMIN_TOKEN": s.admin_token}
    bad = [k for k, v in current.items() if v == DEV_DEFAULTS[k]]
    if Path(s.clients_file).resolve() == DEMO_CLIENTS_FILE.resolve():
        bad.append("OPENRESOLVE_CLIENTS_FILE (the bundled demo registry, whose tokens are public)")
    # The admin and SCIM tokens are checked before the failure limit applies (so a lockout can't block the
    # break-glass token), which means guessing is only slowed, not capped. Require long random values.
    for name, value in (("OPENRESOLVE_ADMIN_TOKEN", s.admin_token), ("OPENRESOLVE_SCIM_TOKEN", s.scim_token)):
        if value != DEV_DEFAULTS[name] and len(value) < MIN_SECRET_TOKEN_LENGTH:
            bad.append(f"{name} (shorter than {MIN_SECRET_TOKEN_LENGTH} characters; use e.g. "
                       "python -c 'import secrets; print(secrets.token_urlsafe(32))')")
    if bad:
        raise RuntimeError(
            "Refusing to start: these settings are unsafe (public dev defaults or too weak): " + ", ".join(bad) + ". "
            "Set real values (see the Deployment docs), or set OPENRESOLVE_DEV_MODE=1 for a local demo.")


settings = Settings()
