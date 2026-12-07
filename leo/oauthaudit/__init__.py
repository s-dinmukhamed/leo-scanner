"""OAuth / OIDC misconfiguration audit engine.

Public surface:
  * :class:`OauthAuditor` — the engine (injectable ``httpx`` client → hermetic tests).
  * :class:`OauthAuditConfig` / :class:`OauthAuditResult` — config + output.

Detects the OAuth *account-takeover* primitive (an authorization endpoint that honors
an unregistered, attacker-controlled ``redirect_uri``) plus metadata misconfiguration
(implicit flow, missing PKCE, cleartext endpoints, ``none`` client auth). Read-only:
the redirect probe uses a reserved ``.invalid`` marker and is never followed.
"""

from .engine import OauthAuditor
from .models import (
    ATTACKER_REDIRECT_MARKER,
    WELL_KNOWN_PATHS,
    OauthAuditConfig,
    OauthAuditResult,
)

OAUTH_AUDIT_SCANNER = "oauthaudit"

__all__ = [
    "OauthAuditor",
    "OauthAuditConfig",
    "OauthAuditResult",
    "ATTACKER_REDIRECT_MARKER",
    "WELL_KNOWN_PATHS",
    "OAUTH_AUDIT_SCANNER",
]
