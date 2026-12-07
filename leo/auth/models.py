"""Pydantic models for the authenticated-scanning module."""

from __future__ import annotations
import logging

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Literal, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, model_validator


class AuthError(Exception):
    """Raised when login / token refresh fails for a role."""


class AuthType(str, Enum):
    """Supported authentication mechanisms for a role."""

    FORM_LOGIN = "form_login"  # POST credentials, capture cookies (+ optional token)
    BEARER = "bearer"          # static bearer token or token from a refresh endpoint
    API_KEY = "api_key"        # static key sent in a configurable header
    SESSION = "session"        # pre-captured browser session (cookie/headers imported)


class SessionVerification(str, Enum):
    """Evidence-based liveness of a principal's identity session."""

    VERIFIED = "verified"
    REJECTED = "rejected"
    UNKNOWN = "unknown"
    EXPIRED = "expired"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_cookie_header(raw: str) -> dict[str, str]:
    """Parse a ``name=value; name2=value2`` Cookie string into a dict.

    Tolerant of the exact strings copied from a browser / DevTools / curl.
    """
    out: dict[str, str] = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip()
        if key:
            out[key] = value.strip()
    return out


class RoleConfig(BaseModel):
    """Declarative configuration for one role, loaded from ``roles.yaml``.

    Only the fields relevant to ``auth_type`` need to be set; a validator enforces
    the minimum per type. Secrets should come from the environment via ``${VAR}``
    interpolation in the YAML rather than being written inline.
    """

    name: str = Field(description="Unique role identifier, e.g. 'admin'.")
    auth_type: AuthType
    privilege: int = Field(
        default=0,
        description=(
            "Relative privilege level (higher = more privileged). Used by the "
            "access-control agent to tell vertical escalation from normal access. "
            "Anonymous is treated as below every role."
        ),
    )
    origin: Optional[str] = Field(
        default=None,
        description="Origin to which this principal's credentials are bound.",
    )

    # Optional, read-only identity oracle. A session is verified only when this
    # endpoint returns the configured JSON identity field with the expected value.
    # The target root and a generic 2xx response are never authentication proof.
    identity_url: Optional[str] = None
    identity_field: Optional[str] = None
    identity_value: Optional[str] = None
    tenant_field: Optional[str] = None
    capabilities_field: Optional[str] = None
    account_state_field: Optional[str] = None

    # --- form_login -------------------------------------------------------
    login_url: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    username_field: str = "username"
    password_field: str = "password"
    extra_login_fields: dict[str, str] = Field(default_factory=dict)
    login_format: Literal["form", "json"] = "form"
    success_status: int = 200
    #: CSRF-aware login: GET the login page first, extract its CSRF token, and
    #: submit it with the credentials. Required by Yii/Django/Rails/Laravel forms.
    csrf: bool = False
    #: Page to GET the CSRF token from; defaults to ``login_url`` when unset.
    csrf_url: Optional[str] = None
    #: Hidden-field name to read the token from; ``None`` = auto-detect
    #: (Yii ``_csrf`` / Django ``csrfmiddlewaretoken`` / Rails / Laravel / meta tag).
    csrf_field: Optional[str] = None
    #: Also send the token in this request header (e.g. ``X-CSRF-Token``) — some
    #: frameworks accept/expect it there in addition to the form field.
    csrf_header: Optional[str] = None
    #: Dotted path to a token in a JSON login/refresh response, e.g.
    #: ``"authentication.token"``. If set, the token is also sent as a header.
    token_json_path: Optional[str] = None

    # --- bearer -----------------------------------------------------------
    token: Optional[str] = None
    refresh_url: Optional[str] = None
    refresh_token: Optional[str] = None
    refresh_token_field: str = "refresh_token"

    # --- api_key ----------------------------------------------------------
    api_key: Optional[str] = None

    # --- session (pre-captured / imported from a logged-in browser) -------
    #: Raw Cookie header, e.g. ``"PHPSESSID=abc; remember=def"`` — the universal
    #: escape hatch for logins the scanner can't drive (OTP/SMS, SSO, MFA, captcha,
    #: multi-step JS). Log in once in a browser, paste the cookie here.
    session_cookie: Optional[str] = None
    #: Pre-captured auth headers, e.g. ``{"Authorization": "Bearer ..."}``.
    session_headers: dict[str, str] = Field(default_factory=dict)
    browser_session_ref: Optional[str] = None

    # --- header shaping (bearer / api_key) --------------------------------
    header_name: str = "Authorization"
    token_prefix: str = "Bearer "

    # --- token lifetime ---------------------------------------------------
    #: Seconds before a session is considered expired and re-authenticated.
    #: ``None`` means "do not expire on a timer" (still refreshed on a 401).
    token_ttl: Optional[int] = None

    @model_validator(mode="after")
    def _validate_per_type(self) -> "RoleConfig":
        if self.auth_type is AuthType.FORM_LOGIN and not self.login_url:
            raise ValueError(f"role '{self.name}': form_login requires 'login_url'")
        if self.auth_type is AuthType.BEARER and not (self.token or self.refresh_url):
            raise ValueError(f"role '{self.name}': bearer requires 'token' or 'refresh_url'")
        if self.auth_type is AuthType.API_KEY and not self.api_key:
            raise ValueError(f"role '{self.name}': api_key requires 'api_key'")
        if self.auth_type is AuthType.SESSION and not (
            self.session_cookie or self.session_headers or self.browser_session_ref
        ):
            raise ValueError(
                f"role '{self.name}': session requires 'session_cookie' or 'session_headers'"
            )
        return self


class Session(BaseModel):
    """A live, authenticated session for a role (cookies + headers + token)."""

    role: str
    origin: Optional[str] = None
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    token: Optional[str] = None
    issued_at: datetime = Field(default_factory=_utcnow)
    expires_at: Optional[datetime] = None
    browser_session_ref: Optional[str] = None
    browser_origin: Optional[str] = None
    local_storage: dict[str, str] = Field(default_factory=dict)
    session_storage: dict[str, str] = Field(default_factory=dict)
    browser_cookies: list[dict[str, object]] = Field(default_factory=list)
    verification: SessionVerification = SessionVerification.UNKNOWN
    principal_identity: dict[str, object] = Field(default_factory=dict)

    def is_expired(self, skew_seconds: int = 30) -> bool:
        """Return ``True`` if the session has expired (refreshed a bit early)."""
        if self.expires_at is None:
            return False
        return _utcnow() >= self.expires_at - timedelta(seconds=skew_seconds)

    def as_scan_auth(self) -> "ScanAuth":
        """Project the session into the material a scanner needs."""
        return ScanAuth(headers=dict(self.headers), cookies=dict(self.cookies))


def origin_key(url: str | None) -> str | None:
    if not url:
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        port = parsed.port or {"http": 80, "https": 443}[parsed.scheme]
        return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{port}"
    except ValueError:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None

class ScanAuth(BaseModel):
    """Auth material passed to a scanner so it runs as a logged-in role.

    Deliberately just headers + cookies: this is what Nuclei/ffuf accept on the
    command line, and it carries no role config or refresh secrets.
    """

    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)

    def is_empty(self) -> bool:
        return not self.headers and not self.cookies
