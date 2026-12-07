"""Subdomain-takeover engine — a fully unauthenticated, WAF-immune critical finder.

For every host (the target apex + every discovered subdomain) it:

1. resolves the CNAME chain;
2. matches it against the known-claimable-service fingerprint DB;
3. confirms decisively — either the service serves its "unclaimed resource" body
   marker, or (for S3/Heroku/Bitbucket-style services) the CNAME target NXDOMAINs.

A finding is emitted ONLY on a decisive match, so the oracle is zero-false-positive.
Crucially the confirming GET hits the *third-party service*, never the target behind
its WAF — so this finds criticals on hardened, WAF-fronted targets where injection
scanners are tarpitted to zero.
"""

from __future__ import annotations

import logging
from typing import Optional
from urllib.parse import urlparse

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .fingerprints import match_fingerprint
from .models import Fingerprint, TakeoverConfig, TakeoverResult, TakeoverVerdict
from .resolver import DnsResolver, LiveDnsResolver

logger = logging.getLogger("leo.subtakeover")


def _host_of(value: str) -> str:
    """Normalize a URL or bare host into a bare lowercase hostname."""
    value = value.strip().lower()
    if "://" in value:
        return urlparse(value).hostname or value
    return value.split("/")[0].split(":")[0]


class SubdomainTakeoverScanner:
    """Detect claimable (takeoverable) subdomains via CNAME + content fingerprint."""

    def __init__(
        self,
        config: Optional[TakeoverConfig] = None,
        resolver: Optional[DnsResolver] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._config = config or TakeoverConfig()
        self._resolver = resolver or LiveDnsResolver()
        self._client = client
        self._owns_client = client is None

    async def run(
        self,
        job_id: str,
        target: str,
        subdomains: Optional[list[str]] = None,
        timeout: Optional[float] = None,
    ) -> TakeoverResult:
        hosts = self._hosts(target, subdomains or [])
        if not hosts:
            return TakeoverResult(job_id=job_id, target=target, skipped_reason="no hosts to check")

        client = self._client or httpx.AsyncClient(
            timeout=timeout or self._config.request_timeout,
            follow_redirects=True,
            headers={"User-Agent": self._config.user_agent},
        )
        findings: list[Finding] = []
        checked = 0
        try:
            for host in hosts:
                checked += 1
                try:
                    finding = await self._check(host, client)
                except Exception:  # defensive: one bad host must not abort the sweep
                    logger.debug("subtakeover: check failed for %s", host, exc_info=True)
                    continue
                if finding is not None:
                    findings.append(finding)
        finally:
            if self._owns_client:
                await client.aclose()

        return TakeoverResult(job_id=job_id, target=target, findings=findings, checked=checked)

    # -- internals ---------------------------------------------------------

    def _hosts(self, target: str, subdomains: list[str]) -> list[str]:
        """Dedupe target + subdomains into a bounded, ordered host list."""
        ordered: list[str] = []
        seen: set[str] = set()
        for value in [target, *subdomains]:
            host = _host_of(value)
            if host and host not in seen:
                seen.add(host)
                ordered.append(host)
        return ordered[: self._config.max_hosts]

    async def _check(self, host: str, client: httpx.AsyncClient) -> Optional[Finding]:
        cnames = await self._resolver.cname_chain(host)
        if not cnames:
            return None
        fp = match_fingerprint(cnames)
        if fp is None:
            return None

        # Dangling path: CNAME delegates to a claimable service whose target NXDOMAINs
        # (S3 bucket / Heroku app / Bitbucket repo that was deleted). The dangling
        # delegation alone is the proof — no body needed.
        if fp.nxdomain_vulnerable and not await self._resolver.resolves(cnames[-1]):
            return self._finding(host, fp, cnames, TakeoverVerdict.DANGLING, marker="NXDOMAIN")

        # Content path: fetch the host and look for the service's unclaimed-resource body.
        body = await self._fetch_body(host, client)
        if body:
            low = body.lower()
            for marker in fp.bodies:
                if marker.lower() in low:
                    return self._finding(host, fp, cnames, TakeoverVerdict.VULNERABLE, marker=marker)
        return None

    @staticmethod
    async def _fetch_body(host: str, client: httpx.AsyncClient) -> Optional[str]:
        for scheme in ("https", "http"):
            try:
                resp = await client.get(f"{scheme}://{host}")
                return resp.text
            except httpx.HTTPError:
                logger.debug("suppressed exception", exc_info=True)
                continue
        return None

    def _finding(
        self, host: str, fp: Fingerprint, cnames: list[str],
        verdict: TakeoverVerdict, *, marker: str,
    ) -> Finding:
        cname_target = cnames[-1] if cnames else "?"
        if verdict is TakeoverVerdict.DANGLING:
            how = (
                f"'{host}' delegates (CNAME → {cname_target}) to {fp.service}, but that "
                f"target no longer resolves (NXDOMAIN). An attacker can register the "
                f"{fp.service} resource and serve content from '{host}'."
            )
        else:
            how = (
                f"'{host}' delegates (CNAME → {cname_target}) to {fp.service}, which is "
                f"serving its unclaimed-resource page (matched: '{marker}'). An attacker "
                f"can claim the {fp.service} resource and serve content from '{host}'."
            )
        ev = Evidence(content_markers=[f"service:{fp.service}", f"verdict:{verdict.value}", f"cname:{cname_target}"])
        return Finding(
            scanner="subtakeover", category="takeover", target=f"https://{host}",
            host=host, endpoint=f"https://{host}",
            name=f"Subdomain takeover: {host} → {fp.service}",
            description=(
                how + " The subdomain is trusted by users and may receive cookies, "
                "OAuth redirects or CSP allowances scoped to the parent domain — so a "
                "takeover enables phishing, session theft and content injection on a "
                "trusted origin."
            ),
            severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
            tags=["subdomain-takeover", "takeover", "dns", "a05", "takeover-confirmed"],
            remediation=(
                f"Remove the dangling DNS record for '{host}', or (re)claim the "
                f"{fp.service} resource it points to. Audit all CNAMEs to third-party "
                "services and decommission them when the service is retired."
            ),
            raw={
                "template-id": f"subtakeover-{fp.service.lower().replace('/', '-')}",
                "service": fp.service, "verdict": verdict.value,
                "cname_target": cname_target,
            },
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.POTENTIAL,
            evidence=ev,
        )
