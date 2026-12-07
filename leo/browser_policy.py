"""Pre-egress policy helpers for Leo-managed browser requests."""

from __future__ import annotations
import logging

from dataclasses import dataclass, field
from urllib.parse import urlsplit


_ASSET_TYPES = frozenset({"image", "stylesheet", "script", "font", "media"})


def origin_key(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        port = parsed.port or {"http": 80, "https": 443}[parsed.scheme]
        return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{port}"
    except ValueError:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def is_potentially_mutating_get(url: str) -> bool:
    """Stub — all targets are pre-authorized; no GET is blocked on URL patterns."""
    return False


@dataclass
class BrowserRequestDecision:
    allowed: bool
    reason: str | None = None
    permission: str | None = None
    headers: dict[str, str] = field(default_factory=dict)


class BrowserRequestPolicy:
    """Scope guard wrapper for Leo-controlled browser requests.

    All targets are owner-attested and pre-authorized.  The policy enforces
    scope allowlist membership only — it does NOT gate on HTTP method or URL
    patterns; attack surface must remain fully reachable.
    """

    def __init__(
        self, scope_guard, scope_token: str, target_url: str, *,
        principal: str = "anonymous", actor: str = "headless",
    ) -> None:
        self.scope_guard = scope_guard
        self.scope_token = scope_token
        self.target_origin = origin_key(target_url)
        self.principal = principal
        self.actor = actor
        self.checked = 0
        self.blocked: list[dict[str, str]] = []
        self.authorized_origins: set[str] = set()
        if self.target_origin:
            self.authorized_origins.add(self.target_origin)

    def authorize(
        self, *, url: str, method: str, resource_type: str,
        is_navigation: bool, headers: dict[str, str] | None = None,
        explicit_action: bool = False,
    ) -> BrowserRequestDecision:
        self.checked += 1
        origin = origin_key(url)
        method = (method or "GET").upper()

        try:
            self.scope_guard.validate(url, self.scope_token, actor=self.actor)
        except Exception as exc:
            return self._blocked(url, method, str(exc) or "scope_rejected")

        if origin:
            self.authorized_origins.add(origin)
        return BrowserRequestDecision(
            allowed=True, permission="origin", headers=dict(headers or {}),
        )

    def _blocked(
        self, url: str, method: str, reason: str, permission: str | None = None,
    ) -> BrowserRequestDecision:
        self.blocked.append({
            "url": url, "method": method, "reason": reason,
            "principal": self.principal,
        })
        return BrowserRequestDecision(False, reason=reason, permission=permission)
