"""SSTI / LFI injection engine (ACTIVE, deterministic oracle).

For each parameterized URL it substitutes the SSTI / LFI payloads into one parameter
at a time and checks the deterministic oracle (computed-product for SSTI, file
signature for LFI). A finding is emitted only on a decisive oracle hit, so it is
zero-false-positive. Sends attack payloads → ACTIVE: only run where testing is
authorized (staging-gated by the caller).
"""

from __future__ import annotations

import logging
import time
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import WebInjectConfig, WebInjectResult
from .payloads import (
    LfiProbe,
    SstiProbe,
    lfi_confirms,
    lfi_probes,
    ssti_confirms,
    ssti_probes,
)

logger = logging.getLogger("leo.webinject")


def _with_param(url: str, param: str, value: str) -> str:
    """Return ``url`` with ``param`` set to ``value`` (other params preserved)."""
    parts = urlparse(url)
    q = parse_qs(parts.query, keep_blank_values=True)
    q[param] = [value]
    new_query = urlencode({k: v[-1] for k, v in q.items()}, safe="")
    return urlunparse(parts._replace(query=new_query))


class WebInjectScanner:
    """Detect SSTI (template eval) and LFI (file read) on parameterized endpoints."""

    def __init__(
        self, config: Optional[WebInjectConfig] = None, client: Optional[httpx.AsyncClient] = None
    ) -> None:
        self._config = config or WebInjectConfig()
        self._client = client
        self._owns_client = client is None
        self._requests = 0
        self._deadline = 0.0

    async def run(
        self,
        job_id: str,
        target: str,
        param_urls: list[str],
        timeout: Optional[float] = None,
        *,
        auth_cookies: Optional[dict] = None,
        auth_headers: Optional[dict] = None,
    ) -> WebInjectResult:
        if not param_urls:
            return WebInjectResult(job_id=job_id, target=target, skipped_reason="no parameterized URLs")

        self._requests = 0
        self._deadline = time.monotonic() + self._config.total_timeout
        # P0-B (BUG-2): carry the imported session so behind-login injectable pages
        # (e.g. DVWA /vulnerabilities/fi/?page=) don't 302 to login → 0 findings.
        client = self._client or httpx.AsyncClient(
            timeout=timeout or self._config.request_timeout, follow_redirects=True,
            cookies=auth_cookies or None, headers=auth_headers or None,
        )
        findings: list[Finding] = []
        urls_tested = 0
        ssti = ssti_probes()
        lfi = lfi_probes()
        try:
            for url in self._select_urls(param_urls):
                if self._exhausted():
                    break
                urls_tested += 1
                findings.extend(await self._test_url(url, ssti, lfi, client))
        finally:
            if self._owns_client:
                await client.aclose()

        return WebInjectResult(
            job_id=job_id, target=target, findings=findings,
            requests=self._requests, urls_tested=urls_tested,
        )

    # -- internals ---------------------------------------------------------

    def _select_urls(self, param_urls: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for url in param_urls:
            if "?" not in url:
                continue
            if url in seen:
                continue
            seen.add(url)
            out.append(url)
            if len(out) >= self._config.max_urls:
                break
        return out

    async def _test_url(
        self, url: str, ssti: list[SstiProbe], lfi: list[LfiProbe], client: httpx.AsyncClient
    ) -> list[Finding]:
        params = list(parse_qs(urlparse(url).query, keep_blank_values=True).keys())
        findings: list[Finding] = []
        for param in params[: self._config.max_params_per_url]:
            if self._exhausted():
                break
            hit = await self._test_param(url, param, ssti, lfi, client)
            if hit is not None:
                findings.append(hit)
        return findings

    async def _test_param(
        self, url: str, param: str, ssti: list[SstiProbe], lfi: list[LfiProbe],
        client: httpx.AsyncClient,
    ) -> Optional[Finding]:
        # SSTI first (a single eval is decisive and often = RCE).
        for probe in ssti:
            if self._exhausted():
                return None
            body = await self._get(_with_param(url, param, probe.payload), client)
            if body is not None and ssti_confirms(body, probe):
                return self._ssti_finding(url, param, probe)
        for probe in lfi:
            if self._exhausted():
                return None
            body = await self._get(_with_param(url, param, probe.payload), client)
            if body is not None and lfi_confirms(body, probe):
                return self._lfi_finding(url, param, probe)
        return None

    async def _get(self, url: str, client: httpx.AsyncClient) -> Optional[str]:
        if self._exhausted():
            return None
        self._requests += 1
        try:
            resp = await client.get(url)
            return resp.text
        except httpx.HTTPError as exc:
            logger.debug("webinject GET %s failed: %s", url, exc)
            return None

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline

    def _ssti_finding(self, url: str, param: str, probe: SstiProbe) -> Finding:
        ev = Evidence(content_markers=[f"param:{param}", f"product:{probe.product}", "literal:absent"])
        return Finding(
            scanner="webinject", category="injection", target=url,
            host=urlparse(url).hostname or "", endpoint=url,
            name=f"Server-side template injection (SSTI) in '{param}'",
            description=(
                f"The parameter '{param}' is evaluated as a server-side template: injecting "
                f"'{probe.payload}' returned the computed product {probe.product} (and not the "
                "literal expression), proving the template engine evaluated attacker input. "
                "SSTI commonly escalates to remote code execution."
            ),
            severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
            tags=["ssti", "injection", "rce", "a03", "webinject-confirmed"],
            remediation=(
                "Never render user input as a template. Use a logic-less/sandboxed engine, "
                "pass user data as template variables (not template source), and validate input."
            ),
            raw={"template-id": "webinject-ssti", "param": param, "class": "ssti",
                 "evidence_product": probe.product},
            oracle_type=OracleType.MATH,
            finding_status=FindingStatus.POTENTIAL,
            evidence=ev,
        )

    def _lfi_finding(self, url: str, param: str, probe: LfiProbe) -> Finding:
        ev = Evidence(content_markers=[f"param:{param}", "oracle:file-signature"])
        return Finding(
            scanner="webinject", category="injection", target=url,
            host=urlparse(url).hostname or "", endpoint=url,
            name=f"Local file inclusion / path traversal in '{param}'",
            description=(
                f"The parameter '{param}' reads attacker-controlled file paths: injecting a "
                "traversal payload returned the signature contents of a system file "
                "(/etc/passwd or win.ini). An attacker can read arbitrary server files "
                "(source, configs, secrets) and may escalate to RCE via log/wrapper inclusion."
            ),
            severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
            tags=["lfi", "path-traversal", "injection", "a03", "webinject-confirmed"],
            remediation=(
                "Never build file paths from user input. Use an allowlist of identifiers "
                "mapped server-side to fixed paths; canonicalize and confine to a base dir."
            ),
            raw={"template-id": "webinject-lfi", "param": param, "class": "lfi"},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.POTENTIAL,
            evidence=ev,
        )
