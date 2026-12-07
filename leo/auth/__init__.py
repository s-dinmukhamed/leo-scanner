"""Authenticated scanning.

Defines roles (sets of credentials) and runs requests on their behalf. Sessions
(cookies / bearer tokens / API keys) are obtained by logging in, cached, and
auto-refreshed when they expire. This is the foundation for authenticated DAST in
later stages — scanners are handed a role's live session so they crawl the app as
a real, logged-in principal.
"""

from .models import AuthError, AuthType, RoleConfig, ScanAuth, Session, SessionVerification
from .role_manager import RoleManager

__all__ = [
    "AuthError",
    "AuthType",
    "RoleConfig",
    "RoleManager",
    "ScanAuth",
    "Session",
    "SessionVerification",
]
