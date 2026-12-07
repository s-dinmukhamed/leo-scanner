"""Models and config for the application-wide CSRF posture check.

Classic application-wide CSRF: state-changing requests are authorized purely by an
ambient session cookie that the browser attaches cross-site, with no anti-CSRF token
and no ``SameSite`` protection. This engine detects that *posture* read-only — it GETs
the target and inspects the ``Set-Cookie`` flags + the body for a token mechanism. It
sends no forged request (that active confirmation is a staging-only upgrade), so it is
safe on prod. Only cookie NAMES / flags are recorded, never cookie values.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding

#: Substrings that identify a session/auth cookie (the thing a CSRF attack rides).
SESSION_COOKIE_HINTS: tuple[str, ...] = (
    "session", "sess", "sid", "sessionid", "phpsessid", "jsessionid",
    "connect.sid", "auth", "token",
)

#: Substrings that identify an anti-CSRF token cookie (its presence = mitigated).
TOKEN_COOKIE_HINTS: tuple[str, ...] = ("csrf", "xsrf")


class CsrfConfig(BaseModel):
    """Bounds for the CSRF posture check."""

    request_timeout: float = Field(default=10.0, gt=0)
    session_cookie_hints: tuple[str, ...] = SESSION_COOKIE_HINTS
    token_cookie_hints: tuple[str, ...] = TOKEN_COOKIE_HINTS


class CsrfResult(BaseModel):
    """Output of a CSRF posture check."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    skipped_reason: Optional[str] = None
    stats: dict = Field(default_factory=dict)
