"""CORS misconfiguration engine — unauthenticated, deterministic.

Sends one benign GET carrying a probe ``Origin`` the server has never seen, then
reads the reply's CORS headers. If the server *reflects* that attacker origin (or
allows ``null``/``*``) **and** sets ``Access-Control-Allow-Credentials: true``, any
website can read the victim's authenticated responses cross-site — a decisive,
read-only oracle (the reflected header IS the proof). No forged authenticated
request is sent.
"""

from __future__ import annotations

import logging
from typing import Optional

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import CorsConfig, CorsResult, CorsVerdict

logger = logging.getLogger("leo.cors")


class CorsScanner:
    """Detect a credential-readable cross-origin policy from reflected CORS headers."""

    def __init__(
        self, config: Optional[CorsConfig] = None, client: Optional[httpx.AsyncClient] = None
    ) -> None:
        self._config = config or CorsConfig()
        self._client = client
        self._owns_client = client is None

    async def run(self, job_id: str, target: str, timeout: Optional[float] = None) -> CorsResult:
        client = self._client or httpx.AsyncClient(
            timeout=timeout or self._config.request_timeout, follow_redirects=True
        )
        origin = self._config.probe_origin
        try:
            resp = await client.get(target, headers={"Origin": origin})
            acao = resp.headers.get("access-control-allow-origin")
            acac = (resp.headers.get("access-control-allow-credentials") or "").strip().lower()
        except httpx.HTTPError as exc:
            logger.debug("cors GET %s failed: %s", target, exc)
            return CorsResult(job_id=job_id, target=target, skipped_reason=str(exc))
        finally:
            if self._owns_client:
                await client.aclose()

        verdict = self._classify(acao, acac == "true", origin)
        finding = self._finding(target, verdict, acao, acac == "true") if verdict is not CorsVerdict.SECURE else None
        return CorsResult(
            job_id=job_id, target=target,
            findings=[finding] if finding else [], verdict=verdict,
        )

    # -- internals ---------------------------------------------------------

    def _classify(self, acao: Optional[str], creds: bool, origin: str) -> CorsVerdict:
        if not acao:
            return CorsVerdict.SECURE
        acao = acao.strip()
        if acao == origin:
            # Server echoed our attacker origin back — it trusts ANY origin.
            return CorsVerdict.REFLECTED_WITH_CREDS if creds else CorsVerdict.REFLECTED_NO_CREDS
        if acao.lower() == "null":
            return CorsVerdict.NULL_WITH_CREDS if creds else CorsVerdict.SECURE
        if acao == "*":
            # ACAO:* with credentials is rejected by browsers but signals a broken policy.
            return CorsVerdict.WILDCARD_WITH_CREDS if creds else CorsVerdict.SECURE
        return CorsVerdict.SECURE

    def _finding(self, target: str, verdict: CorsVerdict, acao: Optional[str], creds: bool) -> Finding:
        decisive = verdict in (CorsVerdict.REFLECTED_WITH_CREDS, CorsVerdict.NULL_WITH_CREDS)
        severity = Severity.HIGH if decisive else (
            Severity.MEDIUM if verdict is CorsVerdict.REFLECTED_NO_CREDS else Severity.LOW
        )
        if decisive:
            how = (
                f"The server returned Access-Control-Allow-Origin: {acao} with "
                "Access-Control-Allow-Credentials: true for an attacker-controlled Origin. "
                "Any malicious website the victim visits can issue credentialed requests and "
                "READ the authenticated responses (account data, tokens, CSRF tokens)."
            )
        elif verdict is CorsVerdict.WILDCARD_WITH_CREDS:
            how = (
                "The server returned Access-Control-Allow-Origin: * together with "
                "Access-Control-Allow-Credentials: true — an invalid, leaky policy indicating "
                "broken CORS handling that often reflects specific origins on other routes."
            )
        else:
            how = (
                f"The server reflects an arbitrary Origin (Access-Control-Allow-Origin: {acao}) "
                "without credentials. Any origin can read responses to endpoints that don't "
                "require the session cookie — exposes data on token/no-cookie APIs."
            )
        tags = ["cors", "a05", "cross-origin"]
        if decisive:
            tags.append("cors-confirmed")
        ev = Evidence(content_markers=[f"acao:{acao}", f"acac:{str(creds).lower()}", f"verdict:{verdict.value}"])
        return Finding(
            scanner="cors", category="access-control", target=target, host="", endpoint=target,
            name="CORS misconfiguration: credential-readable cross-origin policy"
                 if decisive else "CORS misconfiguration: overly permissive origin policy",
            description=how,
            severity=severity, cvss=severity.baseline_cvss,
            tags=tags,
            remediation=(
                "Never reflect an unvalidated Origin. Allow only an explicit allowlist of "
                "trusted origins; never combine Access-Control-Allow-Credentials: true with a "
                "reflected/null/wildcard origin."
            ),
            raw={"template-id": "cors-misconfig", "verdict": verdict.value,
                 "acao": acao, "acac": creds},
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.POTENTIAL,
            evidence=ev,
        )
