"""Default-credential probe engine (ACTIVE, deterministic, zero-FP).

For each candidate endpoint:

1. An anonymous GET must return ``401`` with a ``WWW-Authenticate: Basic`` header
   (so it is genuinely Basic-auth protected — open panels are handled by the
   exposure engine, not here).
2. A **negative baseline**: a random wrong credential must *also* return ``401``.
   This proves the endpoint really validates the credential, so a later ``200`` is
   caused by *our* pair and not by an endpoint that accepts anything → zero FP.
3. Each default pair is tried; the first that flips the baseline ``401 → 200`` is a
   confirmed "default credentials accepted → admin access" CRITICAL.

Sends login attempts, so it is active testing — callers gate it behind ``active``.
The raw password is used only to build the ``Authorization`` header for the live
request and is never stored; findings carry a masked ``user:***`` marker only.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Optional
from urllib.parse import urlparse

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import CredPair, DefaultCredsConfig, DefaultCredsResult

logger = logging.getLogger("leo.defaultcreds")


class DefaultCredsScanner:
    """Confirm default Basic-auth credentials on discovered admin/infra panels."""

    def __init__(
        self,
        config: Optional[DefaultCredsConfig] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._config = config or DefaultCredsConfig()
        self._client = client
        self._owns_client = client is None

    async def run(
        self,
        job_id: str,
        base_url: str,
        hosts: Optional[list[str]] = None,
    ) -> DefaultCredsResult:
        """Probe ``base_url`` (and any extra ``hosts``) for default Basic-auth creds."""
        parsed = urlparse(base_url)
        scheme = parsed.scheme or "https"
        host_list = list(dict.fromkeys([h for h in (hosts or []) if h] or ([parsed.hostname] if parsed.hostname else [])))
        host_list = host_list[: self._config.max_hosts]
        if not host_list:
            return DefaultCredsResult(job_id=job_id, target=base_url, skipped_reason="no hosts")

        urls: list[str] = []
        for host in host_list:
            for path in self._config.paths:
                urls.append(f"{scheme}://{host}{path}")
        urls = urls[: self._config.max_targets]

        client = self._client or httpx.AsyncClient(
            timeout=self._config.request_timeout, follow_redirects=False, verify=False  # noqa: S501
        )
        sem = asyncio.Semaphore(self._config.concurrency)
        endpoints_basic = 0
        lock = asyncio.Lock()

        async def _probe(url: str) -> Optional[Finding]:
            nonlocal endpoints_basic
            async with sem:
                try:
                    r0 = await client.get(url)
                except httpx.HTTPError:
                    logger.debug("suppressed exception", exc_info=True)
                    return None
                if r0.status_code != 401:
                    return None  # not Basic-protected (open → exposure stage handles it)
                if "basic" not in (r0.headers.get("www-authenticate", "").lower()):
                    return None
                async with lock:
                    endpoints_basic += 1
                # Negative baseline: a random wrong pair MUST stay 401, else the
                # endpoint accepts anything and a later 200 would be a false positive.
                rand = (f"vulnscan_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex)
                try:
                    rbase = await client.get(url, auth=rand)
                except httpx.HTTPError:
                    logger.debug("suppressed exception", exc_info=True)
                    return None
                if rbase.status_code != 401:
                    return None
                for pair in self._config.pairs:
                    try:
                        rp = await client.get(url, auth=(pair.username, pair.password))
                    except httpx.HTTPError:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if rp.status_code == 200:  # 401 → 200 with our pair = confirmed
                        return self._finding(url, pair, rp)
            return None

        try:
            results = await asyncio.gather(*(_probe(u) for u in urls))
        finally:
            if self._owns_client:
                await client.aclose()

        findings = [f for f in results if f is not None]
        return DefaultCredsResult(
            job_id=job_id, target=base_url, findings=findings,
            stats={
                "urls_probed": len(urls),
                "basic_auth_endpoints": endpoints_basic,
                "confirmed": len(findings),
            },
        )

    # -- internals ---------------------------------------------------------

    def _finding(self, url: str, pair: CredPair, resp: httpx.Response) -> Finding:
        host = urlparse(url).hostname or ""
        ev = Evidence(
            resp_status=resp.status_code,
            content_markers=[f"basic-auth:{pair.masked}", "baseline-401->authed-200"],
        )
        return Finding(
            scanner="defaultcreds",
            category="broken-auth",
            target=url,
            host=host,
            endpoint=url,
            name=f"Default credentials accepted ({pair.masked})",
            description=(
                f"The Basic-auth endpoint {url} rejected a random credential (401) but "
                f"accepted the well-known default pair {pair.masked} (200) — an attacker "
                "has full admin access to this panel. On a Tomcat manager / CI / DB panel "
                "this is typically a direct path to remote code execution or data theft."
            ),
            severity=Severity.CRITICAL,
            cvss=Severity.CRITICAL.baseline_cvss,
            tags=["default-credentials", "a07", "broken-auth", "default-creds-confirmed"],
            remediation=(
                "Change the default credentials immediately and restrict the panel to an "
                "internal network / VPN. Rotate any secrets reachable through it."
            ),
            raw={
                "template-id": "default-credentials",
                "username": pair.username,
                "credential": pair.masked,  # password never stored
                "status": resp.status_code,
            },
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.CONFIRMED,
            evidence=ev,
        )
