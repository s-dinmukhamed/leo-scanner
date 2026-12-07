"""Pydantic models and config for endpoint discovery."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, model_validator


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AccessResult(str, Enum):
    """Outcome of one principal reaching one endpoint."""

    ACCESSIBLE = "accessible"      # 2xx
    REDIRECT = "redirect"          # 3xx (often a login redirect)
    UNAUTHORIZED = "unauthorized"  # 401
    FORBIDDEN = "forbidden"        # 403
    NOT_FOUND = "not_found"        # 404
    OTHER = "other"                # other 4xx/5xx
    ERROR = "error"               # network/timeout error
    UNKNOWN = "unknown"            # mapped but not probed (e.g. POST forms)


def access_from_status(status: Optional[int]) -> AccessResult:
    """Map an HTTP status code to an :class:`AccessResult`."""
    if status is None:
        return AccessResult.UNKNOWN
    if 200 <= status < 300:
        return AccessResult.ACCESSIBLE
    if 300 <= status < 400:
        return AccessResult.REDIRECT
    if status == 401:
        return AccessResult.UNAUTHORIZED
    if status == 403:
        return AccessResult.FORBIDDEN
    if status == 404:
        return AccessResult.NOT_FOUND
    return AccessResult.OTHER


class ParamLocation(str, Enum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"


class Param(BaseModel):
    """A request parameter, optionally enriched from a declared/client contract."""

    name: str
    location: ParamLocation
    type: str = "unknown"
    format: Optional[str] = None
    required: bool = False
    example: Any = None
    example_source: str = "unknown"


class EndpointContract(BaseModel):
    """One source's operation contract; variants survive endpoint de-duplication."""

    source: str
    route_template: Optional[str] = None
    operation_id: Optional[str] = None
    summary: Optional[str] = None
    parameters: list[Param] = Field(default_factory=list)
    request_content: dict[str, Any] = Field(default_factory=dict)
    responses: dict[str, Any] = Field(default_factory=dict)
    security_requirements: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ref: Optional[str] = None
    client_id: Optional[str] = None
    confidence: str = "medium"
    source_span: dict[str, int] = Field(default_factory=dict)
    unresolved_expressions: list[str] = Field(default_factory=list)
    request_headers: dict[str, Any] = Field(default_factory=dict)
    server_variants: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[dict[str, Any]] = Field(default_factory=list)


class EndpointComparison(BaseModel):
    """Explicit comparison between static contract assumptions and traffic evidence."""

    comparison_id: str
    static_evidence_ref: str
    observed_evidence_refs: list[str] = Field(default_factory=list)
    client_id: Optional[str] = None
    static_method: str = "UNKNOWN"
    observed_methods: list[str] = Field(default_factory=list)
    differences: list[str] = Field(default_factory=list)


class RoleAccess(BaseModel):
    """How one principal fared against an endpoint."""

    role: str
    result: AccessResult
    status_code: Optional[int] = None


class EndpointObservation(BaseModel):
    """One source's evidence for an endpoint, retained beside other observations."""

    source: str = "unknown"
    route_type: str = "unknown"  # declared | static | observed | unknown
    method: str = "UNKNOWN"
    original_url: Optional[str] = None
    resolved_url: Optional[str] = None
    evidence_ref: Optional[str] = None
    role_context: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _normalize_method(cls, value):
        if isinstance(value, dict):
            data = dict(value)
            method = str(data.get("method") or "UNKNOWN").strip().upper()
            data["method"] = method if method and method not in {"*", "ANY", "NULL"} else "UNKNOWN"
            return data
        return value


def _effective_origin(url: str | None) -> tuple[str | None, str | None, int | None]:
    """Normalize an URL origin, materializing default HTTP(S) ports."""
    if not url:
        return None, None, None
    try:
        parsed = urlsplit(url if "://" in url else f"https://{url}")
        scheme = parsed.scheme.lower() or None
        host = (parsed.hostname or "").lower() or None
        if not host:
            return scheme, None, None
        port = parsed.port
        if port is None:
            port = {"http": 80, "https": 443}.get(scheme)
        return scheme, host, port
    except (TypeError, ValueError):
        return None, None, None


class Endpoint(BaseModel):
    """Endpoint identity and compatible summary fields plus lossless observations."""

    path_template: str = Field(description="Normalized path, e.g. '/users/{id}'.")
    method: str = Field(default="UNKNOWN", description="HTTP method, or UNKNOWN when absent.")
    params: list[Param] = Field(default_factory=list)
    examples: list[str] = Field(default_factory=list, description="Concrete endpoint URLs.")
    access: dict[str, RoleAccess] = Field(default_factory=dict)
    reachable_by: list[str] = Field(default_factory=list)
    example_body: Optional[dict] = None
    example_headers: Optional[dict] = None
    source: Optional[str] = Field(default="crawler", description="Legacy single-source summary.")
    observed: bool = Field(default=False, description="Legacy compatibility flag.")
    scheme: Optional[str] = None
    host: Optional[str] = None
    effective_port: Optional[int] = None
    observations: list[EndpointObservation] = Field(default_factory=list)
    contracts: list[EndpointContract] = Field(default_factory=list)
    comparisons: list[EndpointComparison] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _migrate_legacy_endpoint(cls, value):
        if not isinstance(value, dict):
            return value
        data = dict(value)
        method = str(data.get("method") or "UNKNOWN").strip().upper()
        data["method"] = method if method and method not in {"*", "ANY", "NULL"} else "UNKNOWN"

        examples = data.get("examples") or []
        origin_url = data.get("resolved_url") or data.get("url") or (examples[0] if examples else None)
        scheme, host, port = _effective_origin(origin_url)
        data["scheme"] = (data.get("scheme") or scheme or None)
        data["host"] = (data.get("host") or host or None)
        explicit_port = data.get("effective_port")
        if explicit_port is None:
            explicit_port = port
        if explicit_port is None and data.get("host"):
            explicit_port = {"http": 80, "https": 443}.get(
                str(data.get("scheme") or "").lower()
            )
        data["effective_port"] = explicit_port if explicit_port is not None else port
        if data["scheme"]:
            data["scheme"] = str(data["scheme"]).lower()
        if data["host"]:
            data["host"] = str(data["host"]).lower()

        if not data.get("observations"):
            source = data.get("source") or "unknown"
            access = data.get("access") or {}
            status_was_seen = any(
                (row.get("status_code") if isinstance(row, dict) else getattr(row, "status_code", None)) is not None
                for row in access.values()
            )
            source_l = str(source).lower()
            route_type = (
                "observed" if data.get("observed") or status_was_seen
                else "declared" if source_l in {"openapi", "schema_ingest", "swagger"}
                else "static" if source_l in {"jsrecon", "source_map", "sourcemap"}
                else "unknown"
            )
            role_context = {
                "access": {
                    role: (row.model_dump(mode="json") if isinstance(row, RoleAccess) else row)
                    for role, row in access.items()
                }
            } if access else {}
            data["observations"] = [{
                "source": source,
                "route_type": route_type,
                "method": data["method"],
                "original_url": origin_url,
                "resolved_url": origin_url,
                "evidence_ref": data.get("evidence_ref"),
                "role_context": role_context,
            }]
        return data


EndpointKey = tuple[str, str, int | None, str, str]


def endpoint_key(endpoint: Endpoint, base_url: str | None = None) -> EndpointKey:
    """Canonical endpoint identity: scheme, host, effective port, method, path."""
    scheme, host, port = endpoint.scheme, endpoint.host, endpoint.effective_port
    if not host:
        url = next((obs.resolved_url for obs in endpoint.observations if obs.resolved_url), None)
        url = url or (endpoint.examples[0] if endpoint.examples else None) or base_url
        scheme, host, port = _effective_origin(url)
    return (
        (scheme or "").lower(), (host or "").lower(), port,
        (endpoint.method or "UNKNOWN").upper(), endpoint.path_template,
    )


def merge_endpoint(existing: Endpoint, incoming: Endpoint, *, base_url: str | None = None) -> Endpoint:
    """Merge same-identity endpoints without dropping provenance; safe to repeat."""
    if endpoint_key(existing, base_url) != endpoint_key(incoming, base_url):
        raise ValueError("cannot merge endpoints with different canonical identities")
    import json

    params_by_json = {
        json.dumps(p.model_dump(mode="json"), sort_keys=True, separators=(",", ":")): p
        for p in [*existing.params, *incoming.params]
    }
    params = {}
    for p in params_by_json.values():
        key = (p.location.value, p.name)
        previous = params.get(key)
        # Keep a stable flattened view for legacy consumers; full conflicting
        # declarations remain intact in the per-source contracts below.
        if previous is None or json.dumps(p.model_dump(mode="json"), sort_keys=True) < json.dumps(
            previous.model_dump(mode="json"), sort_keys=True
        ):
            params[key] = p
    observations_by_json = {
        json.dumps(obs.model_dump(mode="json"), sort_keys=True, separators=(",", ":")): obs
        for obs in [*existing.observations, *incoming.observations]
    }
    observations = [observations_by_json[key] for key in sorted(observations_by_json)]
    contracts_by_json = {
        json.dumps(contract.model_dump(mode="json"), sort_keys=True, separators=(",", ":")): contract
        for contract in [*existing.contracts, *incoming.contracts]
    }
    source_values = {obs.source for obs in observations if obs.source != "unknown"}
    source_rank = {
        "observed": 5, "katana": 4, "jsrecon": 3,
        "openapi": 2, "schema_ingest": 2, "crawler": 1,
    }
    summary_source = (
        min(source_values, key=lambda source: (-source_rank.get(source, 0), source))
        if source_values else (existing.source or incoming.source)
    )
    access: dict[str, RoleAccess] = {}
    for role, record in [*existing.access.items(), *incoming.access.items()]:
        if role not in access or record.model_dump_json() < access[role].model_dump_json():
            access[role] = record

    def stable_value(left, right):
        values = [value for value in (left, right) if value is not None]
        return min(values, key=lambda item: json.dumps(item, sort_keys=True)) if values else None

    merged = existing.model_copy(deep=True)
    merged.params = [params[key] for key in sorted(params)]
    merged.examples = sorted(set(existing.examples) | set(incoming.examples))
    merged.observations = observations
    merged.contracts = [contracts_by_json[key] for key in sorted(contracts_by_json)]
    comparisons_by_json = {
        json.dumps(comparison.model_dump(mode="json"), sort_keys=True, separators=(",", ":")): comparison
        for comparison in [*existing.comparisons, *incoming.comparisons]
    }
    merged.comparisons = [comparisons_by_json[key] for key in sorted(comparisons_by_json)]
    merged.source = summary_source
    merged.observed = (
        existing.observed or incoming.observed
        or any(obs.route_type == "observed" for obs in observations)
    )
    merged.reachable_by = sorted(set(existing.reachable_by) | set(incoming.reachable_by))
    merged.access = access
    merged.example_body = stable_value(existing.example_body, incoming.example_body)
    merged.example_headers = stable_value(existing.example_headers, incoming.example_headers)
    scheme, host, port, _, _ = endpoint_key(existing, base_url)
    merged.scheme, merged.host, merged.effective_port = scheme or None, host or None, port
    return merged


def merge_endpoints(endpoints: list[Endpoint], *, base_url: str | None = None) -> list[Endpoint]:
    """Merge an endpoint collection deterministically by canonical identity."""
    merged: dict[EndpointKey, Endpoint] = {}
    for original in endpoints:
        endpoint = original.model_copy(deep=True)
        key = endpoint_key(endpoint, base_url)
        merged[key] = (
            merge_endpoint(merged[key], endpoint, base_url=base_url)
            if key in merged else endpoint
        )
    return [merged[key] for key in sorted(merged)]


class DiscoveryStats(BaseModel):
    """Coverage / cost statistics for a discovery run."""

    total_endpoints: int = 0
    total_requests: int = 0
    requests_by_principal: dict[str, int] = Field(default_factory=dict)
    failed_roles: list[str] = Field(default_factory=list)
    truncated: bool = Field(
        default=False, description="True if a depth/request/time limit was hit."
    )
    blocked_actions: list[dict[str, str]] = Field(default_factory=list)
    duration_s: float = 0.0


class EndpointMap(BaseModel):
    """The full discovery result for a job."""

    job_id: str
    target: str
    base_url: str
    created_at: datetime = Field(default_factory=_utcnow)
    principals: list[str] = Field(
        default_factory=list, description="Principals crawled (roles + 'anonymous')."
    )
    endpoints: list[Endpoint] = Field(default_factory=list)
    stats: DiscoveryStats = Field(default_factory=DiscoveryStats)


class DiscoveryConfig(BaseModel):
    """Bounds for a discovery crawl (keep it polite and finite)."""

    max_depth: int = Field(default=3, ge=0, description="Max link depth from the seed.")
    max_requests: int = Field(
        default=200, ge=1, description="Max requests per principal."
    )
    max_states_per_path: int = Field(
        default=0, ge=0,
        description="Optional query-state cap per path; 0 uses the overall request/time budget.",
    )
    request_timeout: float = Field(
        default=10.0, gt=0, description="Per-request timeout (seconds)."
    )
    seed_retries: int = Field(
        default=2, ge=0,
        description="Extra attempts for the seed request (a failed seed empties "
        "the whole crawl, so it gets retried where ordinary pages don't).",
    )
    seed_timeout_multiplier: float = Field(
        default=3.0, ge=1.0,
        description="Timeout multiplier for the seed request — heavy homepages "
        "(large WP pages) routinely exceed the per-request timeout.",
    )
    total_timeout: int = Field(
        default=300, ge=1, description="Overall wall-clock budget for the crawl (s)."
    )
    include_anonymous: bool = Field(
        default=True, description="Also crawl with no authentication."
    )
    max_examples: int = Field(
        default=3, ge=1, description="Concrete example URLs kept per endpoint."
    )
    delay: float = Field(
        default=0.0, ge=0, description="Optional delay between requests (seconds)."
    )
