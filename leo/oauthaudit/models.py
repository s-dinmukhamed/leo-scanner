"""Models and config for the OAuth / OIDC misconfiguration audit engine.

Two read-only signals, same hermetic-testability as the other HTTP engines (the
``httpx`` client is injectable):

  * **redirect_uri validation** — the classic OAuth *account-takeover* primitive. If
    the authorization endpoint honors an unregistered, attacker-controlled
    ``redirect_uri``, the issued code/token is delivered to the attacker. We observe
    the server's *validation behavior* with a benign ``.invalid`` marker and never
    follow the redirect, complete a flow, or send credentials.
  * **authorization-server metadata** — the published ``.well-known`` document is a
    content oracle for deprecated/loose configuration (implicit flow, no PKCE,
    cleartext endpoints, ``none`` client auth).

SECURITY: strictly read-only. The redirect_uri probe is a single GET whose marker
host is the reserved, non-routable ``.invalid`` TLD (RFC 2606) — so even an honored
redirect points nowhere real, and we never follow it.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding

#: Reserved, non-routable marker (RFC 2606 ``.invalid``) used as the attacker
#: ``redirect_uri``. Honoring it proves the validation flaw without any real target.
ATTACKER_REDIRECT_MARKER: str = "https://oauth-redirect-audit.invalid/cb"

#: Where authorization-server / OIDC metadata is published. Includes the ADFS mount
#: (``/adfs/.well-known/openid-configuration``) — a corporate SSO IdP that publishes its
#: authorization endpoint there, feeding the redirect_uri-takeover probe (a reference target C3/C5).
WELL_KNOWN_PATHS: tuple[str, ...] = (
    ".well-known/openid-configuration",
    ".well-known/oauth-authorization-server",
    "adfs/.well-known/openid-configuration",
    "auth/realms/master/.well-known/openid-configuration",  # Keycloak default realm
)


class OauthAuditConfig(BaseModel):
    """Scope + bounds for an OAuth audit."""

    enabled: bool = True
    request_timeout: float = Field(default=10.0, gt=0)
    attacker_marker: str = ATTACKER_REDIRECT_MARKER
    well_known_paths: list[str] = Field(default_factory=lambda: list(WELL_KNOWN_PATHS))


class OauthAuditResult(BaseModel):
    """Output of an OAuth audit."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
    skipped_reason: str = ""
