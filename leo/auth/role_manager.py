"""Role manager: logins, session storage, auto-refresh, and ``authed_request``.

One :class:`RoleManager` owns every role's session. It logs in lazily, caches the
resulting session, transparently re-authenticates expired sessions, and exposes
:meth:`authed_request` to perform HTTP calls on a role's behalf (retrying once on
a ``401``). The HTTP client is injectable so the whole module is testable without
a network.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import httpx
import yaml
from pydantic import ValidationError

from .csrf import CsrfToken, extract_csrf_token
from .models import (
    AuthError, AuthType, RoleConfig, Session, SessionVerification,
    origin_key, parse_cookie_header,
)

logger = logging.getLogger("leo.auth")

#: Privilege level assigned to the anonymous (unauthenticated) principal.
ANONYMOUS_PRIVILEGE = -1

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(text: str) -> str:
    """Replace ``${VAR}`` occurrences with environment values (missing -> empty)."""

    def repl(match: re.Match[str]) -> str:
        value = os.environ.get(match.group(1))
        if value is None:
            logger.warning("roles.yaml references undefined env var %s", match.group(1))
            return ""
        return value

    return _ENV_RE.sub(repl, text)


def dig(data: Any, dotted_path: str) -> Optional[Any]:
    """Walk a dotted path through nested dicts, returning ``None`` if absent."""
    cur = data
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _dig_identity(payload: Any, dotted_path: str) -> Any:
    current = payload
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


class SessionStore:
    """In-memory session storage keyed by role name.

    Swap this for a disk/redis-backed implementation to persist sessions across
    restarts; the rest of the module only depends on get/set/clear.
    """

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}

    def get(self, role: str) -> Optional[Session]:
        return self._sessions.get(role)

    def set(self, role: str, session: Session) -> None:
        self._sessions[role] = session

    def clear(self, role: str) -> None:
        self._sessions.pop(role, None)


class RoleManager:
    """Manages authenticated sessions for a fixed set of configured roles."""

    def __init__(
        self,
        roles: dict[str, RoleConfig],
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
        default_ttl: int = 3600,
        authorize_request: Callable[[str, str], object] | None = None,
    ) -> None:
        self._roles = roles
        self._store = SessionStore()
        self._client = client or httpx.AsyncClient(
            timeout=timeout, follow_redirects=True
        )
        self._default_ttl = default_ttl
        self._authorize_request = authorize_request
        self._locks: dict[str, asyncio.Lock] = {}
        #: Per-principal victim canary markers (planted nonce / email / unique id).
        #: The access-control agent uses these to confirm IDOR decisively.
        self._canaries: dict[str, list[str]] = {}
        self._verification: dict[str, dict[str, Any]] = {}
        #: Optional response hook — a fire-and-forget callback the orchestrator wires to
        #: harvest the ID pool (``deepscan.id_pool.pool_add``). Every HTTP response that
        #: passes through this manager (any stage, any role) is offered to the hook, so
        #: id-shaped tokens the target hands out ANYWHERE become attacker input for the
        #: next probe class WITHOUT touching each individual stage. Must never raise —
        #: a hook error is swallowed so a broken harvest can never abort a real probe.
        self._response_hook: Optional[Callable[[httpx.Response], None]] = None

    # -- construction ------------------------------------------------------

    @classmethod
    def from_yaml(cls, path: Path, **kwargs) -> "RoleManager":
        """Build a manager from a ``roles.yaml`` file (with ``${ENV}`` expansion).

        A missing or empty file yields a manager with no roles rather than an
        error, so the server starts fine before any roles are configured.
        """
        roles: dict[str, RoleConfig] = {}
        if path.exists():
            raw = expand_env(path.read_text())
            data = yaml.safe_load(raw) or {}
            for entry in data.get("roles", []) or []:
                name = entry.get("name", "<unnamed>") if isinstance(entry, dict) else "<invalid>"
                try:
                    cfg = RoleConfig(**entry)
                except ValidationError as exc:
                    # A misconfigured role (e.g. an unset ${ENV} secret) is skipped
                    # with a warning rather than taking down the whole server.
                    logger.warning("Skipping role '%s': %s", name, exc.errors()[0].get("msg", exc))
                    continue
                if cfg.name in roles:
                    raise ValueError(f"duplicate role name '{cfg.name}' in {path}")
                roles[cfg.name] = cfg
        else:
            logger.info("roles file %s not found; no authenticated roles loaded.", path)
        return cls(roles, **kwargs)

    def add_role(
        self,
        cfg: RoleConfig,
        session: Optional[Session] = None,
        *,
        overwrite: bool = False,
    ) -> None:
        """Register a role programmatically (e.g. an auto-provisioned account).

        If a live ``session`` is supplied it is stored directly, so :meth:`request_as`
        uses it without a login round-trip. Without one, the role logs in lazily per
        ``cfg`` on first use. This is the hand-off point for the ``provisioner``:
        accounts created via a public signup become first-class roles available to
        ``bola`` / ``access-control`` / ``paramminer`` through ``request_as``.
        """
        if cfg.name in self._roles and not overwrite:
            raise ValueError(f"role '{cfg.name}' already exists")
        self._roles[cfg.name] = cfg
        if session is not None:
            self._store.set(cfg.name, session)
        logger.info("Registered role '%s' programmatically (session=%s).",
                    cfg.name, session is not None)

    def import_session(
        self,
        name: str,
        *,
        cookie: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
        privilege: int = 1,
        ttl: Optional[int] = None,
        canary: Optional[str] = None,
        origin: Optional[str] = None,
        browser_session_ref: Optional[str] = None,
        browser_origin: Optional[str] = None,
        local_storage: Optional[dict[str, str]] = None,
        session_storage: Optional[dict[str, str]] = None,
        browser_cookies: Optional[list[dict[str, Any]]] = None,
    ) -> RoleConfig:
        """Register (or replace) a role from a PRE-CAPTURED browser session at runtime.

        The universal escape hatch for logins the scanner can't drive itself
        (OTP/SMS, SSO, MFA, captcha, multi-step JS): log in once in a browser, paste
        the authenticated cookie/token, and the role is immediately usable by
        ``request_as`` / ``bola`` / ``access-control`` — no login round-trip, no
        ``roles.yaml`` edit, no restart.
        """
        cfg = RoleConfig(
            name=name, auth_type=AuthType.SESSION, privilege=privilege,
            session_cookie=cookie, session_headers=headers or {}, token_ttl=ttl,
            origin=origin_key(origin), browser_session_ref=browser_session_ref,
        )
        session = self._login_session(cfg)
        session.browser_session_ref = browser_session_ref
        session.browser_origin = origin_key(browser_origin or origin)
        session.local_storage = {str(k): str(v) for k, v in (local_storage or {}).items()}
        session.session_storage = {str(k): str(v) for k, v in (session_storage or {}).items()}
        session.browser_cookies = [dict(cookie) for cookie in (browser_cookies or [])
                                    if isinstance(cookie, dict)]
        self.add_role(cfg, session=session, overwrite=True)
        if canary:
            self.register_canary(name, canary)
        return cfg

    async def verify_identity(self, role: str) -> dict[str, Any]:
        """Check an explicitly configured, read-only identity endpoint.

        No endpoint, HTTP 200 at the application root, or an unparseable response
        yields ``unknown``. The GET goes through the existing request scope guard.
        """
        cfg = self._role(role)
        session = self._store.get(role)
        if session is not None and session.is_expired():
            result = {"status": SessionVerification.EXPIRED.value, "identity": {}}
            self._verification[role] = result
            return result
        if (not cfg.identity_url or not cfg.identity_field
                or not (cfg.identity_value or "").strip()):
            result = {"status": SessionVerification.UNKNOWN.value, "identity": {}}
            self._verification[role] = result
            if session is not None:
                session.verification = SessionVerification.UNKNOWN
            return result
        expected_origin = origin_key(session.origin if session else self._role_origin(cfg))
        if not expected_origin or origin_key(cfg.identity_url) != expected_origin:
            result = {"status": SessionVerification.UNKNOWN.value, "identity": {},
                      "reason": "identity_endpoint_origin_mismatch"}
            self._verification[role] = result
            if session is not None:
                session.verification = SessionVerification.UNKNOWN
            return result
        try:
            response = await self.request_as(role, "GET", cfg.identity_url, timeout=12.0)
            if response.status_code in {401, 403}:
                result = {"status": SessionVerification.REJECTED.value, "identity": {},
                          "http_status": response.status_code}
            elif not 200 <= response.status_code < 300:
                result = {"status": SessionVerification.UNKNOWN.value, "identity": {},
                          "http_status": response.status_code}
            else:
                try:
                    payload = response.json()
                except Exception:
                    payload = None
                actual = _dig_identity(payload, cfg.identity_field)
                expected = cfg.identity_value
                if actual is None:
                    result = {"status": SessionVerification.UNKNOWN.value, "identity": {},
                              "http_status": response.status_code,
                              "reason": "identity_signal_missing"}
                elif str(actual) != str(expected):
                    result = {"status": SessionVerification.REJECTED.value, "identity": {
                        "identity": str(actual),
                    }, "http_status": response.status_code,
                              "reason": "identity_mismatch"}
                else:
                    identity = {"identity": str(actual)}
                    for key, field_name in (("tenant", cfg.tenant_field),
                                             ("capabilities", cfg.capabilities_field),
                                             ("account_state", cfg.account_state_field)):
                        if field_name:
                            value = _dig_identity(payload, field_name)
                            if value is not None:
                                identity[key] = value
                    result = {"status": SessionVerification.VERIFIED.value,
                              "identity": identity, "http_status": response.status_code}
        except Exception as exc:
            result = {"status": SessionVerification.UNKNOWN.value, "identity": {},
                      "reason": type(exc).__name__}
        self._verification[role] = result
        if session is not None:
            session.verification = SessionVerification(result["status"])
            session.principal_identity = dict(result.get("identity") or {})
        return result

    def verification_of(self, role: str) -> dict[str, Any]:
        return dict(self._verification.get(role, {
            "status": SessionVerification.UNKNOWN.value, "identity": {},
        }))

    def mark_verification(self, role: str, status: SessionVerification | str,
                          reason: str = "") -> None:
        state = SessionVerification(status)
        value: dict[str, Any] = {"status": state.value, "identity": {}}
        if reason:
            value["reason"] = reason
        self._verification[role] = value
        session = self._store.get(role)
        if session is not None:
            session.verification = state

    def browser_session(self, role: str, *, target_origin: str) -> Session | None:
        """Return browser auth state only when its recorded origin exactly matches."""
        session = self._store.get(role)
        if session is None or origin_key(target_origin) is None:
            return None
        bound = origin_key(session.browser_origin or session.origin)
        has_auth_state = bool(session.cookies or session.browser_cookies
                              or session.local_storage or session.session_storage
                              or session.headers.get("Authorization")
                              or session.headers.get("authorization"))
        if bound != origin_key(target_origin) or not has_auth_state:
            return None
        return session

    # -- introspection -----------------------------------------------------

    def list_roles(self) -> list[str]:
        """Return the names of all configured roles."""
        return list(self._roles)

    def has_role(self, role: str) -> bool:
        return role in self._roles

    def role_config(self, role: str) -> RoleConfig:
        """Return the configuration for ``role`` (raises :class:`AuthError`)."""
        return self._role(role)

    def register_canary(self, principal: str, *markers: str) -> None:
        """Register unique victim marker(s) for ``principal`` (a planted nonce, the
        account's email/username, or any string distinctive to its private data).

        The access-control agent confirms IDOR decisively when another principal's
        response contains one of these — proof of cross-user data access (zero-FP).
        """
        bucket = self._canaries.setdefault(principal, [])
        for marker in markers:
            marker = (marker or "").strip()
            if marker and marker not in bucket:
                bucket.append(marker)

    def canaries(self) -> dict[str, list[str]]:
        """Per-principal registered canary markers (only non-empty buckets)."""
        return {name: list(markers) for name, markers in self._canaries.items() if markers}

    def privilege_of(self, principal: Optional[str]) -> int:
        """Privilege level of a principal; anonymous (``None``) is the floor."""
        if principal is None:
            return ANONYMOUS_PRIVILEGE
        cfg = self._roles.get(principal)
        return cfg.privilege if cfg else ANONYMOUS_PRIVILEGE

    def _role(self, role: str) -> RoleConfig:
        try:
            return self._roles[role]
        except KeyError as exc:
            raise AuthError(
                f"Unknown role '{role}'. Configured: {', '.join(self._roles) or '(none)'}"
            ) from exc

    def _lock(self, role: str) -> asyncio.Lock:
        # Per-role lock prevents concurrent duplicate logins (thundering herd).
        return self._locks.setdefault(role, asyncio.Lock())

    # -- public API --------------------------------------------------------

    async def get_session(self, role: str) -> Session:
        """Return a valid session for ``role``, logging in / refreshing as needed."""
        cfg = self._role(role)
        async with self._lock(role):
            session = self._store.get(role)
            if session is not None and not session.is_expired():
                return session
            session = await self._login(cfg)
            self._store.set(role, session)
            logger.info("Authenticated role '%s' (%s).", role, cfg.auth_type.value)
            return session

    def peek_session(self, role: str) -> Optional[Session]:
        """Return the CACHED session for a role WITHOUT triggering a login.

        For PoC/exploit generation and reporting: bake the auth that actually worked
        into the emitted script, but never fire a network login as a side effect.
        """
        return self._store.get(role)

    async def invalidate(self, role: str) -> None:
        """Drop a cached session so the next use forces re-authentication."""
        self._store.clear(role)

    def set_response_hook(
        self, hook: Optional[Callable[[httpx.Response], None]]
    ) -> None:
        """Install a fire-and-forget response callback. Pass ``None`` to clear.

        Every HTTP response that leaves ``request_as`` / ``authed_request`` is offered
        to the hook, so a caller can harvest id-shaped tokens (``deepscan.id_pool``)
        or run universal body oracles (``deepscan.body_oracles``) WITHOUT touching each
        individual stage. Hook errors are swallowed — the hook is opportunistic, a
        broken harvest must never abort a real probe.
        """
        self._response_hook = hook

    def _fire_response_hook(self, response: httpx.Response) -> None:
        hook = self._response_hook
        if hook is None:
            return
        try:
            hook(response)
        except Exception as exc:  # noqa: BLE001 — hook is opportunistic; never fatal
            logger.debug("response hook raised (ignored): %s", exc)

    async def authed_request(
        self, role: str, method: str, url: str, **kwargs
    ) -> httpx.Response:
        """Perform an HTTP request as ``role``.

        Injects the role's cookies and headers, then retries exactly once after a
        forced re-login if the server answers ``401`` (handles silently-expired
        tokens). Extra ``kwargs`` are forwarded to ``httpx`` (``params``, ``json``,
        ``data``, ``content``, per-call ``headers`` / ``cookies`` to merge, ...).
        """
        session = await self.get_session(role)
        origin = session.origin or self._role_origin(self._role(role))
        if origin is not None and origin != origin_key(url):
            response = await self._send_anonymous(method, url, kwargs)
            self._fire_response_hook(response)
            return response
        if origin is None and (session.cookies or session.headers):
            logger.warning(
                "Role '%s' has credentials but no origin; sending them to %s. "
                "Pass origin= to import_session to suppress this warning.",
                role, url,
            )
        response = await self._send(session, method, url, kwargs)
        if response.status_code == 401:
            logger.info("Role '%s' got 401; refreshing session and retrying.", role)
            await self.invalidate(role)
            session = await self.get_session(role)
            response = await self._send(session, method, url, kwargs)
        self._fire_response_hook(response)
        return response

    async def request_as(
        self, principal: Optional[str], method: str, url: str, **kwargs
    ) -> httpx.Response:
        """Single request as ``principal`` (a role name, or ``None`` for anonymous).

        Unlike :meth:`authed_request`, this performs exactly one send (no retry on
        ``401``), which is what a crawler wants: a genuine ``401``/``403`` is a
        result to record, not a reason to re-login on every protected URL. Session
        reuse and TTL-based auto-refresh still apply via :meth:`get_session`.
        """
        kwargs.pop("credential_origin", None)  # legacy callers may still send it
        if principal is None:
            response = await self._send_anonymous(method, url, kwargs)
        else:
            session = await self.get_session(principal)
            origin = (
                session.origin or self._role_origin(self._role(principal))
            )
            if origin is None or origin != origin_key(url):
                response = await self._send_anonymous(method, url, kwargs)
            else:
                response = await self._send(session, method, url, kwargs)
        self._fire_response_hook(response)
        return response

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    # -- request plumbing --------------------------------------------------

    async def _send(
        self, session: Session, method: str, url: str, kwargs: dict
    ) -> httpx.Response:
        kwargs = dict(kwargs)
        merged_headers = {**session.headers, **(kwargs.pop("headers", None) or {})}
        merged_cookies = {**session.cookies, **(kwargs.pop("cookies", None) or {})}
        # Send cookies via an explicit Cookie header rather than the per-request
        # ``cookies=`` kwarg (deprecated, and ambiguous on a client shared by
        # several roles).
        if merged_cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())
            existing = merged_headers.get("Cookie")
            merged_headers["Cookie"] = (
                f"{existing}; {cookie_str}" if existing else cookie_str
            )
        else:
            merged_headers.setdefault("Cookie", "")
        principal = session.role
        return await self._request_guarded(
            method.upper(), url, principal, headers=merged_headers, **kwargs
        )

    def _role_origin(self, cfg: RoleConfig) -> str | None:
        return (
            origin_key(cfg.origin) or origin_key(cfg.login_url)
            or origin_key(cfg.refresh_url) or origin_key(cfg.csrf_url)
            or origin_key(cfg.identity_url)
        )

    async def _send_anonymous(self, method: str, url: str, kwargs: dict) -> httpx.Response:
        safe_kwargs = dict(kwargs)
        headers = dict(safe_kwargs.pop("headers", {}) or {})
        for key in list(headers):
            if key.lower() in {"authorization", "cookie", "proxy-authorization"}:
                headers.pop(key, None)
        headers["Cookie"] = ""
        safe_kwargs.pop("cookies", None)
        return await self._request_guarded(
            method.upper(), url, "anonymous", headers=headers, **safe_kwargs,
        )

    async def _request_guarded(
        self, method: str, url: str, principal: str, **kwargs,
    ) -> httpx.Response:
        """Send request; scope validation is handled upstream by the caller."""
        return await self._client.request(method, url, **kwargs)

    # -- login strategies --------------------------------------------------

    async def _login(self, cfg: RoleConfig) -> Session:
        if cfg.auth_type is AuthType.FORM_LOGIN:
            return await self._login_form(cfg)
        if cfg.auth_type is AuthType.BEARER:
            return await self._login_bearer(cfg)
        if cfg.auth_type is AuthType.API_KEY:
            return self._login_api_key(cfg)
        if cfg.auth_type is AuthType.SESSION:
            return self._login_session(cfg)
        raise AuthError(f"Unsupported auth_type '{cfg.auth_type}'")  # pragma: no cover

    def _login_session(self, cfg: RoleConfig) -> Session:
        """Build a session from PRE-CAPTURED material (no network call).

        This is how the scanner authenticates against apps whose login it cannot
        replicate: the operator imports a logged-in browser session (cookie + any
        auth headers) and the scanner acts as that principal directly.
        """
        cookies = parse_cookie_header(cfg.session_cookie or "")
        headers = dict(cfg.session_headers)
        if not cookies and not headers and not cfg.browser_session_ref:
            raise AuthError(f"role '{cfg.name}': session has no cookie or headers")
        return Session(
            role=cfg.name, origin=self._role_origin(cfg), cookies=cookies, headers=headers,
            expires_at=self._expiry(cfg.token_ttl),
            browser_session_ref=cfg.browser_session_ref,
        )

    async def _login_form(self, cfg: RoleConfig) -> Session:
        """Log in by POSTing credentials, capturing cookies and an optional token."""
        payload = {
            cfg.username_field: cfg.username or "",
            cfg.password_field: cfg.password or "",
            **cfg.extra_login_fields,
        }
        post_headers: dict[str, str] = {}
        # Cookies the login page planted (e.g. Django ``csrftoken``, Yii ``_csrf``):
        # frameworks pair the form token with a cookie, so both must be carried.
        carried_cookies: dict[str, str] = {}
        if cfg.csrf:
            token_value, carried_cookies = await self._fetch_csrf(cfg)
            if token_value is not None:
                payload[token_value.field] = token_value.value
                if cfg.csrf_header:
                    post_headers[cfg.csrf_header] = token_value.value
            if carried_cookies:
                # Send via an explicit Cookie header, not the per-request ``cookies=``
                # kwarg (deprecated / ambiguous on a shared client) — same as ``_send``.
                post_headers["Cookie"] = "; ".join(
                    f"{k}={v}" for k, v in carried_cookies.items()
                )

        kwargs: dict[str, Any] = (
            {"json": payload} if cfg.login_format == "json" else {"data": payload}
        )
        if post_headers:
            kwargs["headers"] = post_headers
        try:
            resp = await self._request_guarded(
                "POST", cfg.login_url, cfg.name, **kwargs,
            )
        except httpx.HTTPError as exc:
            raise AuthError(f"role '{cfg.name}': login request failed: {exc}") from exc

        if resp.status_code != cfg.success_status:
            raise AuthError(
                f"role '{cfg.name}': login returned {resp.status_code} "
                f"(expected {cfg.success_status})"
            )

        # Start from the login-page cookies so a token cookie survives even if the
        # POST response doesn't re-set it; POST cookies (the session id) win.
        cookies = {**carried_cookies, **dict(resp.cookies)}
        headers: dict[str, str] = {}
        token: Optional[str] = None
        if cfg.token_json_path:
            token = self._extract_token(resp, cfg.token_json_path)
            if token:
                headers[cfg.header_name] = f"{cfg.token_prefix}{token}"

        if not cookies and not headers:
            raise AuthError(
                f"role '{cfg.name}': login succeeded but yielded no cookies or token"
            )

        return Session(
            role=cfg.name,
            origin=self._role_origin(cfg),
            cookies=cookies,
            headers=headers,
            token=token,
            expires_at=self._expiry(cfg.token_ttl),
        )

    async def _fetch_csrf(
        self, cfg: RoleConfig
    ) -> tuple[Optional["CsrfToken"], dict[str, str]]:
        """GET the login page and extract its CSRF token + the cookies it set.

        A missing token is not fatal here (returns ``None``): the page may not use
        CSRF, or use a scheme we don't recognise — the POST still proceeds and a
        genuine rejection surfaces as a clear non-success status downstream.
        """
        url = cfg.csrf_url or cfg.login_url
        try:
            resp = await self._request_guarded("GET", url, cfg.name)
        except httpx.HTTPError as exc:
            raise AuthError(
                f"role '{cfg.name}': CSRF page request failed: {exc}"
            ) from exc
        token = extract_csrf_token(resp.text, field=cfg.csrf_field)
        if token is None:
            logger.warning(
                "role '%s': csrf enabled but no token found on %s", cfg.name, url
            )
        return token, dict(resp.cookies)

    async def _login_bearer(self, cfg: RoleConfig) -> Session:
        """Build a bearer session from a static token or a refresh endpoint."""
        token = cfg.token
        if cfg.refresh_url:
            refreshed = await self._refresh_bearer(cfg)
            token = refreshed or token
        if not token:
            raise AuthError(f"role '{cfg.name}': no bearer token available")
        return Session(
            role=cfg.name,
            origin=self._role_origin(cfg),
            headers={cfg.header_name: f"{cfg.token_prefix}{token}"},
            token=token,
            expires_at=self._expiry(cfg.token_ttl),
        )

    def _login_api_key(self, cfg: RoleConfig) -> Session:
        """Build a static API-key session (no network call, never time-expires)."""
        return Session(
            role=cfg.name,
            origin=self._role_origin(cfg),
            headers={cfg.header_name: f"{cfg.token_prefix}{cfg.api_key}"},
            token=cfg.api_key,
            expires_at=self._expiry(cfg.token_ttl),
        )

    async def _refresh_bearer(self, cfg: RoleConfig) -> Optional[str]:
        """Exchange a refresh token for a new access token at ``refresh_url``."""
        body = {cfg.refresh_token_field: cfg.refresh_token or ""}
        try:
            resp = await self._request_guarded(
                "POST", cfg.refresh_url, cfg.name, json=body,
            )
        except httpx.HTTPError as exc:
            raise AuthError(f"role '{cfg.name}': token refresh failed: {exc}") from exc
        if resp.status_code != cfg.success_status:
            raise AuthError(
                f"role '{cfg.name}': token refresh returned {resp.status_code}"
            )
        path = cfg.token_json_path or "token"
        return self._extract_token(resp, path)

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _extract_token(resp: httpx.Response, dotted_path: str) -> Optional[str]:
        try:
            data = resp.json()
        except ValueError:
            logger.debug("suppressed exception", exc_info=True)
            return None
        value = dig(data, dotted_path)
        return str(value) if value is not None else None

    def _expiry(self, ttl: Optional[int]) -> Optional[datetime]:
        if ttl is None:
            return None
        return _utcnow() + timedelta(seconds=ttl)
