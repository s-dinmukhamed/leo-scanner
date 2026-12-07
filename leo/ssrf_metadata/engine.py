"""SSRF → cloud-metadata engine.

For each URL-typed parameter on the discovered surface, substitute a cloud metadata
URL and GET the endpoint as the chosen principal. If the response reflects metadata
or credential markers, the server made the inner request → SSRF confirmed (CONTENT;
credentials ⇒ critical). Optionally also fires a blind OAST payload.

Read-only and allowlist-fenced (the verifier/scope guard already pinned the target
host). Credential values are never stored — only the marker names that matched.
"""

from __future__ import annotations

import logging
import time
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from ..auth import AuthError, RoleManager
from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from ..oast import OastClient, OastCorrelator
from .models import (
    INTERNAL_TARGETS,
    METADATA_PROVIDERS,
    URL_PARAM_HINTS,
    InternalTarget,
    MetadataProvider,
    SsrfConfig,
    SsrfMetadataResult,
)

logger = logging.getLogger("leo.ssrf_metadata")


def url_param_candidates(url: str) -> list[str]:
    """Return query-param names on ``url`` that plausibly carry a fetched URL."""
    q = parse_qsl(urlparse(url).query, keep_blank_values=True)
    names = [k for k, _ in q]
    hinted = [n for n in names if any(h in n.lower() for h in URL_PARAM_HINTS)]
    return hinted or names  # fall back to all params if none look URL-ish


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


class SsrfMetadataScanner:
    """Probes URL-typed params with cloud-metadata payloads."""

    def __init__(
        self,
        roles: RoleManager,
        config: SsrfConfig | None = None,
        oast: Optional[OastClient] = None,
    ) -> None:
        self._roles = roles
        self._config = config or SsrfConfig()
        self._oast = OastCorrelator(oast) if oast else None
        self._requests = 0
        # Per-URL baseline body cache — see _baseline_body(). One fetch per unique
        # URL regardless of how many candidate params share it.
        self._baseline_cache: dict[str, Optional[str]] = {}
        self._deadline = 0.0

    async def run(
        self,
        job_id: str,
        target: str,
        candidates: list[tuple[str, str]],
        role: str = "anonymous",
        timeout: int | None = None,
    ) -> SsrfMetadataResult:
        """Probe ``candidates`` = list of ``(url, param_name)`` for SSRF→metadata."""
        started = time.monotonic()
        budget = self._config.total_timeout if timeout is None else min(self._config.total_timeout, timeout)
        self._deadline = started + budget
        self._requests = 0

        findings: list[Finding] = []
        seen: set[str] = set()
        for url, param in candidates[: self._config.max_candidates]:
            if self._exhausted():
                break
            key = f"{urlparse(url).path}|{param}"
            if key in seen:
                continue
            seen.add(key)
            hit = await self._probe_param(url, param, role)
            if hit is not None:
                findings.append(hit)

        return SsrfMetadataResult(
            job_id=job_id, target=target, role=role, findings=findings,
            stats={"requests": self._requests, "candidates": len(seen),
                   "findings": len(findings),
                   "duration_s": round(time.monotonic() - started, 3)},
        )

    # -- internals ---------------------------------------------------------

    async def _probe_param(self, url: str, param: str, role: str) -> Finding | None:
        # Differential oracle: a marker must appear in the PAYLOAD response and be
        # ABSENT from the unmodified page. Without this, a generic marker (e.g. the
        # DigitalOcean provider's bare `"region"`) false-positives on any page that
        # legitimately contains that substring — confirmed live: `role="region"`, the
        # standard ARIA attribute on carousel components, matched `"region"` on a
        # plain homepage with zero SSRF payload, firing a fake HIGH on every id-like
        # query param the page happened to have. Control-twin discipline: only a
        # marker the CONTROL page doesn't have can prove the inner fetch happened.
        baseline = await self._baseline_body(url, role)
        for provider in METADATA_PROVIDERS:
            if self._exhausted():
                return None
            for meta_url in provider.urls:
                if self._exhausted():
                    return None
                body = await self._send(url, param, meta_url, provider, role)
                if body is None:
                    continue
                creds = [m for m in provider.cred_markers if m in body and m not in (baseline or "")]
                info = [m for m in provider.info_markers if m in body and m not in (baseline or "")]
                if creds:
                    return self._finding(url, param, provider, creds, role, critical=True)
                if info:
                    return self._finding(url, param, provider, info, role, critical=False)
        # Internal pivot beyond cloud metadata: file:// disclosure, gopher/dict
        # Redis, internal ES — each confirmed by a decisive service marker (P1.2).
        if self._config.probe_internal:
            hit = await self._probe_internal(url, param, role)
            if hit is not None:
                return hit
        # Blind OAST fallback: server reaches our collector with no reflection.
        if self._oast is not None:
            return await self._probe_oast(url, param, role)
        return None

    async def _probe_internal(self, url: str, param: str, role: str) -> Finding | None:
        """Pivot the SSRF to internal targets / non-HTTP schemes, matching a decisive
        service marker so a generic 200 body can never false-positive. Same
        differential discipline as _probe_param — a marker already on the baseline
        page never counts (defense-in-depth even though these markers are already
        fairly decisive service banners)."""
        baseline = await self._baseline_body(url, role)
        for target in INTERNAL_TARGETS:
            if self._exhausted():
                return None
            for payload in target.urls:
                if self._exhausted():
                    return None
                body = await self._send_raw(url, param, payload, role)
                if body is None:
                    continue
                hits = [m for m in target.markers if m in body and m not in (baseline or "")]
                if hits:
                    return self._internal_finding(url, param, target, payload, hits, role)
        return None

    async def _baseline_body(self, url: str, role: str) -> str | None:
        """Fetch ``url`` UNCHANGED (no SSRF payload substituted) once, cached per URL.

        The control response for the differential oracle above — negative-control
        discipline: a marker is only evidence of the inner fetch if the ordinary page
        doesn't already contain it.
        """
        if url in self._baseline_cache:
            return self._baseline_cache[url]
        if self._exhausted():
            self._baseline_cache[url] = None
            return None
        self._requests += 1
        principal = None if role in ("anonymous", "", None) else role
        try:
            resp = await self._roles.request_as(
                principal, "GET", url, timeout=self._config.request_timeout,
                follow_redirects=False,
            )
            body = resp.text[: self._config.max_body_bytes]
        except (httpx.HTTPError, AuthError) as exc:
            logger.debug("ssrf baseline fetch %s failed: %s", url, exc)
            body = None
        self._baseline_cache[url] = body
        return body

    async def _send(
        self, url: str, param: str, meta_url: str, provider: MetadataProvider, role: str
    ) -> str | None:
        if self._exhausted():
            return None
        probe_url = _with_param(url, param, meta_url)
        self._requests += 1
        headers = {k: v for k, v in provider.headers}
        principal = None if role in ("anonymous", "", None) else role
        try:
            resp = await self._roles.request_as(
                principal, "GET", probe_url, headers=headers,
                timeout=self._config.request_timeout, follow_redirects=False,
            )
        except (httpx.HTTPError, AuthError) as exc:
            logger.debug("ssrf probe %s failed: %s", probe_url, exc)
            return None
        return resp.text[: self._config.max_body_bytes]

    async def _send_raw(self, url: str, param: str, payload: str, role: str) -> str | None:
        """Send an SSRF payload as the fetched value, no provider-specific headers."""
        if self._exhausted():
            return None
        probe_url = _with_param(url, param, payload)
        self._requests += 1
        principal = None if role in ("anonymous", "", None) else role
        try:
            resp = await self._roles.request_as(
                principal, "GET", probe_url,
                timeout=self._config.request_timeout, follow_redirects=False,
            )
        except (httpx.HTTPError, AuthError) as exc:
            logger.debug("ssrf internal probe %s failed: %s", probe_url, exc)
            return None
        return resp.text[: self._config.max_body_bytes]

    def _internal_finding(
        self, url: str, param: str, target: InternalTarget, payload: str,
        markers: list[str], role: str,
    ) -> Finding:
        path = urlparse(url).path
        sev = Severity.CRITICAL if target.critical else Severity.HIGH
        scheme = urlparse(payload).scheme
        return Finding(
            scanner="ssrf_metadata", category="ssrf", target=url,
            host=urlparse(url).hostname or "", endpoint=f"{path}?{param}=",
            name=f"SSRF → {target.name} via '{param}'",
            description=(
                f"Parameter '{param}' on {path} is server-side request forgeable beyond "
                f"cloud metadata: pointing it at '{payload}' ({scheme}://) made the server "
                f"reach {target.name} and reflect a service-specific marker ({markers}). "
                "The server will fetch arbitrary internal targets / non-HTTP schemes — an "
                "attacker can read local files or reach internal-only datastores and admin "
                "planes the perimeter hides."
            ),
            severity=sev, cvss=sev.baseline_cvss,
            tags=["ssrf", "internal-pivot", "a01", target.id, f"scheme-{scheme}"]
                 + (["local-file-read"] if target.id == "file_passwd" else []),
            remediation=(
                "Allowlist outbound URL schemes (http/https only — block file/gopher/dict) "
                "and destinations; resolve+pin the host and reject link-local/loopback/"
                "internal ranges; never pass user URLs to a fetch library that follows "
                "arbitrary schemes."
            ),
            raw={"template-id": f"ssrf-internal-{target.id}", "param": param,
                 "payload": payload, "markers": markers},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.CONFIRMED,
            evidence=Evidence(content_markers=markers),
        )

    async def _probe_oast(self, url: str, param: str, role: str) -> Finding | None:
        assert self._oast is not None
        token, domain = self._oast.new_probe()
        probe_url = _with_param(url, param, f"http://{domain}/")
        self._requests += 1
        principal = None if role in ("anonymous", "", None) else role
        try:
            await self._roles.request_as(principal, "GET", probe_url,
                                         timeout=self._config.request_timeout)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            return None
        interaction = await self._oast.confirm(token)
        if interaction is None:
            return None
        f = self._finding(url, param, METADATA_PROVIDERS[0], [], role, critical=False, blind=True)
        f.oracle_type = OracleType.OAST
        f.evidence.oast_correlation_id = interaction.correlation_id
        f.evidence.oast_protocol = interaction.protocol
        f.name = f"Blind SSRF (out-of-band) via '{param}'"
        f.description = (f"Parameter '{param}' on {urlparse(url).path} triggered an "
                         "out-of-band request to our collector — server-side request forgery.")
        return f

    def _finding(
        self, url: str, param: str, provider: MetadataProvider, markers: list[str],
        role: str, *, critical: bool, blind: bool = False,
    ) -> Finding:
        path = urlparse(url).path
        sev = Severity.CRITICAL if critical else Severity.HIGH
        kind = "cloud credentials" if critical else "cloud metadata"
        return Finding(
            scanner="ssrf_metadata", category="ssrf", target=url,
            host=urlparse(url).hostname or "", endpoint=f"{path}?{param}=",
            name=f"SSRF → {provider.name} {kind} via '{param}'",
            description=(
                f"Parameter '{param}' on {path} is server-side request forgeable: pointing "
                f"it at {provider.name}'s metadata service returned {kind} "
                f"(markers: {markers}). An attacker can read instance credentials/metadata."
            ),
            severity=sev, cvss=sev.baseline_cvss,
            tags=["ssrf", "cloud-metadata", "a01", provider.id]
                 + (["cloud-credentials"] if critical else []),
            remediation=(
                "Validate/allowlist outbound URLs; block link-local/metadata IPs "
                "(169.254.169.254, metadata.google.internal); require IMDSv2 with hop-limit 1."
            ),
            raw={"template-id": f"ssrf-metadata-{provider.id}", "param": param,
                 "provider": provider.id, "markers": markers},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=markers),
        )

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline
