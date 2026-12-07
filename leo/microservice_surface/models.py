"""Data models for microservice surface discovery."""

from __future__ import annotations

MICROSERVICE_SURFACE_SCANNER = "microservice_surface"

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding, Severity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Paths probed on each subdomain to find API specs.
SPEC_PROBE_PATHS: list[str] = [
    "/openapi.json",
    "/openapi.yaml",
    "/api/openapi.json",
    "/asyncapi.json",
    "/asyncapi.yaml",
    "/swagger.json",
    "/api-docs",
    "/api-docs/swagger.json",
    "/v1/api-docs",
    "/docs/openapi.json",
    "/swagger/v1/swagger.json",
]

# Response headers that indicate a WAF / CDN edge is in front of a service.
# Key = header name (lower), value = human-readable label.
WAF_INDICATOR_HEADERS: dict[str, str] = {
    "x-sp-crid": "ServicePipe",
    "cf-ray": "Cloudflare",
    "x-iinfo": "Incapsula / Imperva",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-akamai-session-id": "Akamai",
    "x-fw-hash": "Fortinet WAF",
    "x-middleton-response": "F5 BIG-IP",
    "x-varnish": "Varnish / Fastly",
    "x-cache": "CDN cache (Cloudfront/Fastly)",
    "x-cdn": "Generic CDN",
}

# Path patterns that strongly suggest a test/debug router left in production.
TEST_PATH_PATTERNS: list[str] = [
    "/test/", "/tests/", "/debug/", "/dev/", "/internal/",
    "/staging/", "/sandbox/", "/mock/", "/fake/", "/demo/",
]


class UnauthEndpoint(BaseModel):
    """An endpoint that the API spec declares as requiring no authentication."""

    path: str
    method: str
    summary: str = ""
    severity: Severity
    is_test_path: bool = False
    spec_url: str
    probe_status: Optional[int] = Field(
        default=None,
        description="HTTP status code when probed without credentials (None = not probed).",
    )
    probe_confirmed: bool = Field(
        default=False,
        description="True when probe confirmed no auth enforcement (status != 401/403).",
    )


class SubdomainHit(BaseModel):
    """A subdomain found in JS bundles, with WAF and spec probe results."""

    hostname: str
    resolved_ips: list[str] = Field(default_factory=list)
    http_status: Optional[int] = None
    server: str = ""
    waf_present: bool = False
    waf_vendor: str = ""
    apex_waf_headers_missing: list[str] = Field(
        default_factory=list,
        description="WAF indicator headers present on the apex but absent on this subdomain.",
    )
    spec_urls_found: list[str] = Field(default_factory=list)
    unauth_endpoints: list[UnauthEndpoint] = Field(default_factory=list)
    internal_infra_disclosed: list[str] = Field(
        default_factory=list,
        description="Internal hostnames / broker addresses found in spec files.",
    )


class MicroserviceSurfaceResult(BaseModel):
    """Full output of a microservice surface scan."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=_utcnow)
    apex_waf_headers: dict[str, str] = Field(
        default_factory=dict,
        description="WAF indicator headers detected on the apex (header → vendor).",
    )
    subdomains_found: list[str] = Field(default_factory=list)
    subdomains_live: list[SubdomainHit] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)


class MicroserviceSurfaceConfig(BaseModel):
    """Tuning knobs for the prober."""

    max_bundles: int = Field(default=20, ge=1)
    max_bundle_bytes: int = Field(default=3_000_000)
    request_timeout: float = Field(default=12.0, gt=0)
    total_timeout: int = Field(default=180, ge=10)
    probe_unauth_get: bool = Field(
        default=True,
        description="Probe GET endpoints declared as unauthenticated to confirm HTTP status.",
    )
    probe_unauth_write: bool = Field(
        default=False,
        description="Send a minimal POST/PUT probe to confirm no auth enforcement. "
                    "Disable in production to avoid side effects.",
    )
    max_subdomains: int = Field(default=30, ge=1)
    max_spec_size: int = Field(default=500_000, ge=1)
