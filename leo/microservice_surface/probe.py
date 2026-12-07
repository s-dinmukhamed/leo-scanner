"""Microservice surface prober.

Orchestrates the full chain:
  1. Fetch JS bundles from the apex and extract ``*.apex`` subdomain literals.
  2. For each live in-scope subdomain: compare WAF fingerprint with the apex.
  3. Probe each subdomain for OpenAPI / AsyncAPI spec files.
  4. Parse specs: extract endpoints with no declared authentication.
  5. Optionally probe unauthenticated endpoints to confirm HTTP status.
  6. Build normalized findings.
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from ..jsrecon import patterns as P
from ..models import Finding, OracleType, Severity
from .models import (
    MICROSERVICE_SURFACE_SCANNER,
    SPEC_PROBE_PATHS,
    TEST_PATH_PATTERNS,
    WAF_INDICATOR_HEADERS,
    MicroserviceSurfaceConfig,
    MicroserviceSurfaceResult,
    SubdomainHit,
    UnauthEndpoint,
)

logger = logging.getLogger("leo.microservice_surface")

_WRITE_METHODS = {"post", "put", "patch", "delete"}
_ALL_METHODS = {"get", "head", "options", "post", "put", "patch", "delete"}

# Internal infrastructure hints in spec files (Kafka, internal service names).
_INTERNAL_INFRA_RE = re.compile(
    r"""["']([a-z0-9][\w.-]*\.(internal|local|svc|cluster\.local|one-infra\.ru|kafka[.\w-]*|broker[.\w-]*):\d{2,5})["']""",
    re.I,
)


class MicroserviceSurfaceProber:
    """Discovers and audits microservices referenced in a target's JS bundles."""

    def __init__(
        self,
        config: MicroserviceSurfaceConfig | None = None,
        client: httpx.AsyncClient | None = None,
        learning_db: Path | None = None,
    ) -> None:
        self._cfg = config or MicroserviceSurfaceConfig()
        self._client = client or httpx.AsyncClient(
            timeout=self._cfg.request_timeout,
            follow_redirects=True,
            verify=False,
        )
        self._deadline = 0.0
        # Load learned patterns and extend static lists.
        self._spec_probe_paths = list(SPEC_PROBE_PATHS)
        self._test_path_patterns = list(TEST_PATH_PATTERNS)
        if learning_db is not None:
            self._load_learned(learning_db)

    def _load_learned(self, db_path: Path) -> None:
        """Extend probe/test lists with accumulated knowledge from previous scans."""
        try:
            from ..learning import PatternStoreFile
            store = PatternStoreFile(db_path).load()
            for p in store.spec_probe_paths_list():
                if p not in self._spec_probe_paths:
                    self._spec_probe_paths.append(p)
            for p in store.test_path_prefixes_list():
                if p not in self._test_path_patterns:
                    self._test_path_patterns.append(p)
            if store.spec_probe_paths or store.test_path_prefixes:
                logger.info(
                    "microservice_surface: loaded %d extra spec paths + %d test patterns from learning db",
                    len(store.spec_probe_paths), len(store.test_path_prefixes),
                )
        except Exception as exc:
            logger.debug("microservice_surface: could not load learning db: %s", exc)

    async def probe(
        self,
        job_id: str,
        target: str,
        scope_check=None,
    ) -> MicroserviceSurfaceResult:
        """Run the full chain and return a :class:`MicroserviceSurfaceResult`."""
        started = time.monotonic()
        self._deadline = started + self._cfg.total_timeout
        apex = urlparse(target).hostname or target

        # 1. WAF fingerprint of apex.
        apex_waf = await self._waf_fingerprint(target)

        # 2. Collect subdomain literals from all JS bundles on the page.
        subdomains_raw = await self._extract_subdomains(target, apex)
        logger.info("microservice_surface: %d subdomain(s) found in bundles for %s", len(subdomains_raw), apex)

        # 3. Scope-filter, resolve & probe each subdomain.
        hits: list[SubdomainHit] = []
        for hostname in list(subdomains_raw)[: self._cfg.max_subdomains]:
            if scope_check is not None and not scope_check(hostname):
                logger.debug("microservice_surface: %s out of scope, skipping", hostname)
                continue
            if self._over_budget():
                break
            hit = await self._probe_subdomain(hostname, apex_waf)
            if hit is not None:
                hits.append(hit)

        findings = self._build_findings(target, apex, apex_waf, hits)
        elapsed = round(time.monotonic() - started, 2)

        return MicroserviceSurfaceResult(
            job_id=job_id,
            target=target,
            apex_waf_headers=apex_waf,
            subdomains_found=sorted(subdomains_raw),
            subdomains_live=hits,
            findings=findings,
            stats={
                "subdomains_in_bundles": len(subdomains_raw),
                "subdomains_live": len(hits),
                "specs_found": sum(len(h.spec_urls_found) for h in hits),
                "unauth_endpoints": sum(len(h.unauth_endpoints) for h in hits),
                "duration_s": elapsed,
            },
        )

    async def close(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------------
    # Bundle fetching + subdomain extraction
    # ------------------------------------------------------------------

    async def _extract_subdomains(self, target: str, apex: str) -> set[str]:
        page = await self._get(target)
        if page is None:
            return set()
        srcs = P.script_srcs(page.text)
        base_host = urlparse(target).hostname
        found: set[str] = set()
        for src in srcs[: self._cfg.max_bundles]:
            if self._over_budget():
                break
            url = urljoin(target, src)
            if urlparse(url).hostname != base_host:
                continue
            resp = await self._get(url)
            if resp is None or resp.status_code != 200:
                continue
            js = resp.text[: self._cfg.max_bundle_bytes]
            found |= P.extract_subdomains(js, apex)
        return found

    # ------------------------------------------------------------------
    # WAF fingerprinting
    # ------------------------------------------------------------------

    async def _waf_fingerprint(self, url: str) -> dict[str, str]:
        """Return WAF indicator headers present on ``url`` (header → vendor label)."""
        resp = await self._get(url)
        if resp is None:
            return {}
        h = {k.lower(): v for k, v in resp.headers.items()}
        return {
            hdr: vendor
            for hdr, vendor in WAF_INDICATOR_HEADERS.items()
            if hdr in h
        }

    # ------------------------------------------------------------------
    # Subdomain probing
    # ------------------------------------------------------------------

    async def _probe_subdomain(self, hostname: str, apex_waf: dict[str, str]) -> SubdomainHit | None:
        url = f"https://{hostname}/"
        resp = await self._get(url)
        if resp is None:
            # Try HTTP fallback.
            resp = await self._get(f"http://{hostname}/")
        if resp is None:
            return None

        h = {k.lower(): v for k, v in resp.headers.items()}
        hit_waf = {hdr: vendor for hdr, vendor in WAF_INDICATOR_HEADERS.items() if hdr in h}
        missing_waf = [hdr for hdr in apex_waf if hdr not in h]

        hit = SubdomainHit(
            hostname=hostname,
            http_status=resp.status_code,
            server=h.get("server", ""),
            waf_present=bool(hit_waf),
            waf_vendor=", ".join(hit_waf.values()) if hit_waf else "",
            apex_waf_headers_missing=missing_waf,
        )

        # Probe for API specs (static list + learned paths).
        base = str(resp.url).rstrip("/")
        for path in self._spec_probe_paths:
            if self._over_budget():
                break
            spec_url = base + path
            spec = await self._fetch_spec(spec_url)
            if spec is None:
                continue
            hit.spec_urls_found.append(spec_url)
            infra = self._extract_infra_hints(spec)
            hit.internal_infra_disclosed.extend(infra)
            unauth = await self._classify_unauth(spec, spec_url)
            hit.unauth_endpoints.extend(unauth)

        return hit

    # ------------------------------------------------------------------
    # Spec fetching + parsing
    # ------------------------------------------------------------------

    async def _fetch_spec(self, url: str) -> dict | None:
        resp = await self._get(url)
        if resp is None or resp.status_code not in (200, 206):
            return None
        ct = resp.headers.get("content-type", "")
        raw = resp.text[: self._cfg.max_spec_size]
        try:
            if "yaml" in url or "yaml" in ct:
                return yaml.safe_load(raw)  # type: ignore[no-any-return]
            return json.loads(raw)
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            return None

    def _extract_infra_hints(self, spec: dict) -> list[str]:
        raw = json.dumps(spec)
        return list({m.group(1) for m in _INTERNAL_INFRA_RE.finditer(raw)})

    async def _classify_unauth(self, spec: dict, spec_url: str) -> list[UnauthEndpoint]:
        """Extract endpoints that declare no authentication requirement."""
        global_security = spec.get("security", None)
        # None = no global default = inherits nothing; [] = explicit "no auth".
        paths: dict[str, Any] = spec.get("paths", {})
        results: list[UnauthEndpoint] = []

        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                if method.lower() not in _ALL_METHODS or not isinstance(op, dict):
                    continue
                op_security = op.get("security", _SENTINEL)
                # Endpoint is unauthenticated if:
                #   - it has security: [] (explicit override to no-auth), OR
                #   - it has no security key AND the global default is also absent/empty.
                if op_security is _SENTINEL:
                    if global_security:  # non-empty global default → endpoint is covered
                        continue
                    # No global security either.
                elif op_security:  # non-empty list of schemes → auth required
                    continue

                is_test = any(pat in path.lower() for pat in self._test_path_patterns)
                sev = _severity_for(method.lower(), is_test)
                ep = UnauthEndpoint(
                    path=path,
                    method=method.upper(),
                    summary=op.get("summary", ""),
                    severity=sev,
                    is_test_path=is_test,
                    spec_url=spec_url,
                )

                # Optionally probe to confirm.
                if self._cfg.probe_unauth_get and method.lower() == "get" and not self._over_budget():
                    ep = await self._probe_endpoint(ep, spec_url)
                elif self._cfg.probe_unauth_write and method.lower() in _WRITE_METHODS and not self._over_budget():
                    ep = await self._probe_endpoint(ep, spec_url)

                results.append(ep)

        return results

    async def _probe_endpoint(self, ep: UnauthEndpoint, spec_url: str) -> UnauthEndpoint:
        """Probe the endpoint without credentials and record the HTTP status."""
        base = spec_url.rsplit("/", 1)[0] if "/" in spec_url else spec_url
        # Resolve the spec's server URL if available.
        path = ep.path
        url = urljoin(base + "/", path.lstrip("/"))
        if ep.method == "GET":
            resp = await self._get(url)
        else:
            resp = await self._post_empty(url)
        if resp is not None:
            status = resp.status_code
            ep = ep.model_copy(update={
                "probe_status": status,
                "probe_confirmed": status not in (401, 403),
            })
        return ep

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def _build_findings(
        self,
        target: str,
        apex: str,
        apex_waf: dict[str, str],
        hits: list[SubdomainHit],
    ) -> list[Finding]:
        findings: list[Finding] = []

        for hit in hits:
            base_url = f"https://{hit.hostname}/"

            # WAF bypass finding.
            if apex_waf and hit.apex_waf_headers_missing:
                waf_vendors = ", ".join(apex_waf.values())
                findings.append(Finding(
                    scanner=MICROSERVICE_SURFACE_SCANNER,
                    category="waf-bypass",
                    target=target,
                    host=hit.hostname,
                    endpoint=base_url,
                    name=f"Subdomain outside WAF: {hit.hostname}",
                    description=(
                        f"{hit.hostname} (Server: {hit.server or '?'}) is missing WAF indicator "
                        f"header(s) present on the apex ({', '.join(hit.apex_waf_headers_missing)}). "
                        f"Apex WAF: {waf_vendors}. This subdomain may be directly reachable without "
                        f"anti-DDoS/WAF protection."
                    ),
                    severity=Severity.MEDIUM if not hit.unauth_endpoints else Severity.HIGH,
                    tags=["waf-bypass", "microservice", "recon"],
                    remediation=(
                        f"Route {hit.hostname} through the same WAF/CDN edge as the apex. "
                        "Never expose internal microservices directly to the internet."
                    ),
                    oracle_type=OracleType.BINARY,
                ))

            # Exposed spec files.
            for spec_url in hit.spec_urls_found:
                findings.append(Finding(
                    scanner=MICROSERVICE_SURFACE_SCANNER,
                    category="exposure",
                    target=target,
                    host=hit.hostname,
                    endpoint=spec_url,
                    name=f"API spec publicly accessible: {spec_url.split('/')[-1]}",
                    description=(
                        f"OpenAPI/AsyncAPI spec reachable without auth at {spec_url}. "
                        "Exposes full API structure, route names, parameter schemas and "
                        "security requirements to unauthenticated callers."
                    ),
                    severity=Severity.LOW,
                    tags=["api-spec", "exposure", "microservice"],
                    remediation="Set openapi_url=None in production FastAPI/Swagger config, or gate with auth.",
                    oracle_type=OracleType.BINARY,
                ))

            # Internal infra disclosure.
            if hit.internal_infra_disclosed:
                findings.append(Finding(
                    scanner=MICROSERVICE_SURFACE_SCANNER,
                    category="info-disclosure",
                    target=target,
                    host=hit.hostname,
                    endpoint=base_url,
                    name=f"Internal infrastructure addresses in public spec ({hit.hostname})",
                    description=(
                        "The publicly accessible API spec discloses internal hostnames/ports: "
                        + ", ".join(hit.internal_infra_disclosed[:10])
                        + ". Useful for SSRF targeting and post-exploitation mapping."
                    ),
                    severity=Severity.MEDIUM,
                    tags=["info-disclosure", "internal-infra", "microservice"],
                    remediation="Remove /asyncapi.json and /openapi.json from the public interface.",
                    oracle_type=OracleType.CONTENT,
                ))

            # Unauthenticated endpoints.
            for ep in hit.unauth_endpoints:
                confirmed_note = ""
                if ep.probe_status is not None:
                    confirmed_note = (
                        f" Probe confirmed: HTTP {ep.probe_status} (no 401/403)."
                        if ep.probe_confirmed
                        else f" Probe returned HTTP {ep.probe_status}."
                    )
                test_note = " Path matches test/debug pattern — likely a test router left in production." if ep.is_test_path else ""
                findings.append(Finding(
                    scanner=MICROSERVICE_SURFACE_SCANNER,
                    category="broken-auth",
                    target=target,
                    host=hit.hostname,
                    endpoint=f"https://{hit.hostname}{ep.path}",
                    name=f"Unauthenticated {ep.method} endpoint: {ep.path}",
                    description=(
                        f"{ep.method} {ep.path} declares no authentication in the API spec "
                        f"({ep.spec_url}).{test_note}{confirmed_note}"
                        + (f" Summary: {ep.summary}." if ep.summary else "")
                    ),
                    severity=ep.severity,
                    tags=(
                        ["unauth-endpoint", "broken-auth", "microservice"]
                        + (["test-in-production"] if ep.is_test_path else [])
                        + (["probe-confirmed"] if ep.probe_confirmed else [])
                    ),
                    remediation=(
                        "Add authentication middleware to this endpoint. "
                        "Remove test/debug routers from production builds."
                    ),
                    oracle_type=OracleType.BINARY if ep.probe_confirmed else OracleType.CONTRACT,
                ))

        return findings

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    async def _get(self, url: str) -> httpx.Response | None:
        if self._over_budget():
            return None
        try:
            return await self._client.get(
                url,
                headers={"User-Agent": "Mozilla/5.0 (authorized-pentest)"},
                timeout=self._cfg.request_timeout,
            )
        except Exception as exc:
            logger.debug("microservice_surface GET %s: %s", url, exc)
            return None

    async def _post_empty(self, url: str) -> httpx.Response | None:
        if self._over_budget():
            return None
        try:
            return await self._client.post(
                url,
                content=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "Mozilla/5.0 (authorized-pentest)",
                },
                timeout=self._cfg.request_timeout,
            )
        except Exception as exc:
            logger.debug("microservice_surface POST %s: %s", url, exc)
            return None

    def _over_budget(self) -> bool:
        return time.monotonic() >= self._deadline


# Sentinel to distinguish "key absent" from "key present with value None/[]".
_SENTINEL = object()


def _severity_for(method: str, is_test: bool) -> Severity:
    if is_test and method in _WRITE_METHODS:
        return Severity.CRITICAL
    if method in _WRITE_METHODS:
        return Severity.HIGH
    if is_test:
        return Severity.MEDIUM
    return Severity.LOW
