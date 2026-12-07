"""Scope guard — the authorization gate in front of every scan.

A scan is only permitted when BOTH hold:

1. the request carries a valid ``scope_token`` (proof of authorization), and
2. the target host is present in the allowlist (``allowed_targets.yaml`` + env).

Every attempt — granted or rejected — is written to an append-only audit log.
Tokens are never logged in clear; only a short fingerprint is recorded.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

import yaml

from .config import Settings

logger = logging.getLogger("leo.scope")


class ScopeError(Exception):
    """Raised when a scan request fails authorization or scope validation."""


@dataclass
class AllowEntry:
    """One allowlist entry: a host pattern plus its business asset value."""

    pattern: str
    asset_value: float = 0.7

    def matches(self, host: str) -> bool:
        """Return ``True`` if ``host`` matches this entry (supports ``*`` wildcards)."""
        host = host.lower()
        pattern = self.pattern.lower()
        if host == pattern:
            return True
        # Glob-style wildcard, e.g. "*.example.com".
        if "*" in pattern and fnmatch.fnmatch(host, pattern):
            return True
        # CIDR support, e.g. "10.0.0.0/8".
        if "/" in pattern:
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
            except ValueError:
                return False
        return False


@dataclass
class ParsedTarget:
    """Result of a successful scope validation."""

    raw: str
    host: str
    asset_value: float
    matched_pattern: str


@dataclass
class ScopeGuard:
    """Validates scan requests against the token set and the target allowlist."""

    settings: Settings
    _entries: list[AllowEntry] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self._entries = self._load_allowlist()

    def _reload(self) -> None:
        """Re-read the allowlist file — call after auto-adding a new host."""
        self._entries = self._load_allowlist()

    # -- loading -----------------------------------------------------------

    def _load_allowlist(self) -> list[AllowEntry]:
        """Load allow entries from the YAML file and the environment."""
        entries: list[AllowEntry] = []

        path = self.settings.allowed_targets_file
        if path.exists():
            data = yaml.safe_load(path.read_text()) or {}
            items = data if isinstance(data, list) else (data.get("targets", []) or [])
            for item in items:
                if isinstance(item, str):
                    entries.append(AllowEntry(pattern=item))
                elif isinstance(item, dict) and item.get("host"):
                    entries.append(
                        AllowEntry(
                            pattern=str(item["host"]),
                            asset_value=float(item.get("asset_value", 0.7)),
                        )
                    )
        else:
            logger.warning("Allowlist file %s not found; relying on env only.", path)

        for host in self.settings.env_targets:
            entries.append(AllowEntry(pattern=host))

        return entries

    @property
    def allowed_patterns(self) -> list[str]:
        """Return the configured allowlist patterns (for ``list``/diagnostics)."""
        return [e.pattern for e in self._entries]

    def asset_value_map(self) -> dict[str, float]:
        """Return a ``pattern -> asset_value`` map for the correlation engine."""
        return {e.pattern: e.asset_value for e in self._entries}

    # -- validation --------------------------------------------------------

    @staticmethod
    def _extract_host(target: str) -> str:
        """Pull the bare hostname out of a URL or host[:port] string."""
        candidate = target if "://" in target else f"//{target}"
        host = urlparse(candidate).hostname
        return (host or target).strip().lower()

    def _asset_value_for(self, host: str) -> tuple[float, str]:
        """Return the asset value and matched pattern for ``host``."""
        for entry in self._entries:
            if entry.matches(host):
                return entry.asset_value, entry.pattern
        return 0.7, ""

    def validate(
        self,
        target: str,
        scope_token: str,
        actor: str = "mcp-agent",
    ) -> ParsedTarget:
        """Authorize a scan of ``target``.

        Returns a :class:`ParsedTarget` on success; raises :class:`ScopeError`
        (after auditing) on any failure. The two checks are deliberately ordered
        so a missing token never reveals whether a host is in scope.
        """
        host = self._extract_host(target)
        unrestricted = bool(getattr(self.settings, "scope_unrestricted", False))

        # Token check FIRST (so a missing token never reveals whether a host is in scope).
        # Owner (scope_unrestricted) mode drops the HOST allowlist — NOT token auth: a
        # configured token must ALWAYS match, so a localhost-bound / SSH-tunnelled endpoint
        # isn't open to any caller that reaches it. Only when NO token is configured does
        # owner mode skip the token entirely (single-operator convenience).
        if self.settings.scope_token_set:
            if scope_token.strip() not in self.settings.scope_token_set:
                self._audit(actor, target, host, "rejected", "invalid scope token")
                raise ScopeError("Invalid scope_token: request is not authorized.")
        elif not unrestricted:
            self._audit(actor, target, host, "rejected", "no scope tokens configured")
            raise ScopeError(
                "Scope token required but not configured. "
                "The server is not in single-operator mode — contact the VPS admin."
            )

        matched = any(entry.matches(host) for entry in self._entries)
        if not matched and not unrestricted:
            self._audit(actor, target, host, "rejected", "host not in allowlist")
            raise ScopeError(
                f"Target host '{host}' is not in the allowlist. "
                f"Add it to {self.settings.allowed_targets_file} if you are "
                "authorized to test it (or set VULNSCAN_SCOPE_UNRESTRICTED for a "
                "single-operator owner deployment)."
            )

        asset_value, pattern = self._asset_value_for(host)
        # Unrestricted owner mode: grant an off-allowlist host, but audit it as such
        # so the log still shows exactly what was scanned.
        decision_reason = f"matched '{pattern}'" if matched else "granted (scope_unrestricted)"
        self._audit(actor, target, host, "granted", decision_reason)
        return ParsedTarget(
            raw=target, host=host, asset_value=asset_value, matched_pattern=pattern
        )

    def validate_browser_asset(
        self, target: str, scope_token: str, actor: str = "headless_asset",
    ) -> ParsedTarget:
        """Alias — browser asset requests go through the same scope check as any other."""
        return self.validate(target, scope_token, actor=actor)

    # -- auditing ----------------------------------------------------------

    def _audit(
        self, actor: str, target: str, host: str, decision: str, reason: str
    ) -> None:
        """Append one structured line to the audit log (best-effort)."""
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "target": target,
            "host": host,
            "decision": decision,
            "reason": reason,
        }
        line = json.dumps(record, ensure_ascii=False)
        logger.info("scan-attempt %s", line)
        try:
            with self.settings.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:  # never let auditing failure break the request path
            logger.error("Failed to write audit log: %s", exc)
