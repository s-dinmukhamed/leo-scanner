"""Application-wide CSRF posture engine.

GET the target, read its ``Set-Cookie`` flags and body, and decide whether the app
relies on an ambient session cookie with neither ``SameSite`` protection nor an
anti-CSRF token — the condition under which any state-changing endpoint is forgeable
cross-site. Read-only (a single GET); no forged request is sent.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Optional

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import CsrfConfig, CsrfResult

logger = logging.getLogger("leo.csrf")

#: A token mechanism embedded in the HTML body also mitigates CSRF.
_TOKEN_BODY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""name=["']?_?(csrf|xsrf|_token|authenticity_token)""", re.I),
    re.compile(r"""<meta[^>]+name=["']csrf-token""", re.I),
)


def _samesite(raw_cookie: str) -> Optional[str]:
    """Extract the SameSite value (lowercased) from a Set-Cookie line, or None."""
    m = re.search(r"samesite\s*=\s*([a-z]+)", raw_cookie, re.I)
    return m.group(1).lower() if m else None


class CsrfScanner:
    """Detects the application-wide CSRF posture from cookie flags + body."""

    def __init__(self, config: Optional[CsrfConfig] = None, client: Optional[httpx.AsyncClient] = None) -> None:
        self._config = config or CsrfConfig()
        self._client = client
        self._owns_client = client is None

    async def run(self, job_id: str, target: str, timeout: Optional[float] = None) -> CsrfResult:
        started = time.monotonic()
        client = self._client or httpx.AsyncClient(
            timeout=timeout or self._config.request_timeout, follow_redirects=True
        )
        try:
            resp = await client.get(target)
            set_cookies = list(resp.headers.get_list("set-cookie"))
            body = resp.text
        except httpx.HTTPError as exc:
            logger.debug("csrf GET %s failed: %s", target, exc)
            return CsrfResult(job_id=job_id, target=target, skipped_reason=str(exc))
        finally:
            if self._owns_client:
                await client.aclose()

        finding = self._classify(target, set_cookies, body)
        return CsrfResult(
            job_id=job_id, target=target,
            findings=[finding] if finding else [],
            stats={"cookies_seen": len(set_cookies),
                   "duration_s": round(time.monotonic() - started, 3)},
        )

    # -- internals ---------------------------------------------------------

    def _classify(self, target: str, set_cookies: list[str], body: str) -> Optional[Finding]:
        session_name: Optional[str] = None
        session_samesite: Optional[str] = None
        token_cookie = False

        for raw in set_cookies:
            name = raw.split("=", 1)[0].strip()
            low_name = name.lower()
            if any(h in low_name for h in self._config.token_cookie_hints):
                token_cookie = True
                continue
            if session_name is None and any(h in low_name for h in self._config.session_cookie_hints):
                session_name = name
                session_samesite = _samesite(raw)

        if session_name is None:
            return None  # no cookie session → not the application-wide CSRF class

        token_in_body = any(p.search(body) for p in _TOKEN_BODY_PATTERNS)
        if token_cookie or token_in_body:
            return None  # an anti-CSRF token mechanism is present → mitigated

        # No token. SameSite=Lax/Strict still blocks the cross-site cookie send.
        if session_samesite in ("lax", "strict"):
            return None

        # Cookie-auth, no token, and SameSite is None or unset → forgeable.
        explicit_none = session_samesite == "none"
        severity = Severity.MEDIUM if explicit_none else Severity.LOW
        ss_label = session_samesite or "unset"
        ev = Evidence(content_markers=[f"session-cookie:{session_name}", f"samesite:{ss_label}",
                                       "anti-csrf-token:absent"])
        return Finding(
            scanner="csrf", category="access-control", target=target, host="", endpoint=target,
            name="Application-wide CSRF: session cookie without SameSite or anti-CSRF token",
            description=(
                f"The app authenticates with the '{session_name}' session cookie "
                f"(SameSite={ss_label}) and exposes no anti-CSRF token. A browser attaches "
                "the cookie to cross-site requests, so any state-changing endpoint can be "
                "forged from an attacker page (application-wide CSRF). "
                + ("SameSite=None explicitly permits the cross-site send."
                   if explicit_none else
                   "SameSite is unset, so only the browser default Lax mitigates it — "
                   "GET-based state changes and non-browser clients remain exposed.")
            ),
            severity=severity, cvss=severity.baseline_cvss,
            tags=["csrf", "a01", "session", "samesite"],
            remediation=(
                "Set the session cookie to SameSite=Lax or Strict AND require a per-session "
                "anti-CSRF token (synchronizer token / double-submit) on every state-changing "
                "request; mark the cookie Secure + HttpOnly."
            ),
            raw={"template-id": "csrf-application-wide", "session_cookie": session_name,
                 "samesite": ss_label},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.POTENTIAL,
            evidence=ev,
        )
