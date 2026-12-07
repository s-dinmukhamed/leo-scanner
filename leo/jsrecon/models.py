"""Models and config for JS-bundle recon."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding, Severity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecretHit(BaseModel):
    """A secret matched in a JS bundle. The value is masked — never the full secret."""

    type: str
    masked: str
    severity: Severity
    public_by_design: bool = False
    location: str = Field(description="Bundle URL the secret was found in.")
    validated: bool = Field(default=False, description="Was a live-validation call attempted?")
    live: Optional[bool] = Field(
        default=None, description="True=provider confirmed live, False=rejected, None=inconclusive."
    )
    identity: Optional[str] = Field(
        default=None, description="Masked identity the provider echoed back (the liveness proof)."
    )


class ApiMethod(BaseModel):
    """A single API method extracted from a JS API-client class.

    This is what turns ``get_js_recon`` from a URL grep into a reverse-engineered
    API contract: each method carries its endpoint, argument schema, HTTP method,
    and observed auth mechanism — enough to replay the call correctly (including
    multipart bodies, custom headers, credential formats) without reading the JS
    yourself.
    """

    name: str = Field(description="Method name as declared in the JS class (e.g. 'userGetStatus').")
    endpoint: str = Field(description="API path (e.g. '/ws/amsl/0.1/json/User/GetStatus/init').")
    http_method: str = Field(default="POST", description="HTTP method used (GET/POST/PUT/PATCH/DELETE).")
    arguments: dict = Field(
        default_factory=dict,
        description=(
            "Argument schema extracted from the call site — field names and "
            "example/default values as seen in the JS source. Nested objects are "
            "preserved (e.g. credential: {username, password, country_abbrv})."
        ),
    )
    content_type: str = Field(
        default="json",
        description=(
            "Request body encoding: 'json', 'form', or 'multipart'. Detected from "
            "the JS client: FormData → 'multipart', URLSearchParams → 'form', else 'json'."
        ),
    )
    auth_mechanism: Optional[str] = Field(
        default=None,
        description=(
            "How this method authenticates: 'header:Aofl-Token', 'header:Authorization', "
            "'cookie:session', 'body:token', or None if no auth observed."
        ),
    )
    location: str = Field(default="", description="Bundle URL where this method was found.")
    client_id: str = Field(default="", description="Lexical identity of the API client instance.")
    base_url: Optional[str] = None
    source_span: dict[str, int] = Field(default_factory=dict)
    confidence: str = "low"
    unresolved_expressions: list[str] = Field(default_factory=list)
    request_headers: dict[str, object] = Field(default_factory=dict)
    query_parameters: list[dict[str, object]] = Field(default_factory=list)
    body_fields: dict[str, object] = Field(default_factory=dict)
    operation_type: Optional[str] = None
    graphql_document: Optional[str] = None


class GraphQLOperation(BaseModel):
    operation_type: str
    name: Optional[str] = None
    variables: dict[str, str] = Field(default_factory=dict)
    document: str
    location: str = ""
    source_span: dict[str, int] = Field(default_factory=dict)
    evidence_ref: str = ""
    confidence: str = "medium"


class SelfDocEndpoint(BaseModel):
    """A self-documenting / service-catalog endpoint discovered in JS bundles.

    These endpoints (resource enumerate, swagger, openapi, graphql introspection)
    return the full API surface — call them FIRST before any other probing.
    """

    url: str = Field(description="Full URL to the self-documenting endpoint.")
    type: str = Field(description="Type: 'enumerate', 'swagger', 'openapi', 'graphql_introspection'.")
    location: str = Field(default="", description="Bundle URL where the reference was found.")


class FeatureFlag(BaseModel):
    """A feature flag detected in a JS bundle."""

    name: str = Field(description="Flag name/key as found in the bundle.")
    value: Optional[bool] = Field(
        default=None,
        description="Boolean value if detectable (False = disabled on client but server may still read it).",
    )
    sdk: Optional[str] = Field(
        default=None,
        description="Feature flag SDK detected (launchdarkly/flagsmith/growthbook/etc).",
    )
    location: str = Field(default="", description="Bundle URL where found.")
    context: str = Field(default="", description="Code snippet (~80 chars) for operator context.")


class HiddenParam(BaseModel):
    """A security-sensitive parameter with a falsy default in a JS request payload."""

    name: str = Field(description="Parameter name (e.g. 'is_admin', 'debug', 'role').")
    default_value: Optional[str] = Field(
        default=None,
        description="Default value as coded (false/null/0/undefined/string).",
    )
    location: str = Field(default="", description="Bundle URL where found.")
    context: str = Field(default="", description="Code snippet (~160 chars) for operator context.")


class JsArtifact(BaseModel):
    """One source or resource node in the JS discovery graph."""

    url: str
    parent_url: Optional[str] = None
    source: str
    auth_context: dict[str, str] = Field(default_factory=dict)
    content_hash: Optional[str] = None
    status: str = "pending"
    body_ref: Optional[str] = None
    unresolved_reason: Optional[str] = None
    duplicate_of: Optional[str] = None
    bundle_url: Optional[str] = None
    section_path: str = ""


class JsSourceMapReference(BaseModel):
    bundle_url: str
    map_url: str
    parent_map_url: Optional[str] = None
    section_path: str = ""
    depth: int = 1
    auth_context: dict[str, str] = Field(default_factory=dict)
    status: str = "pending"
    content_hash: Optional[str] = None
    reason: Optional[str] = None


class JsSourceMapSource(BaseModel):
    bundle_url: str
    map_url: str
    source: str
    source_url: str
    section_path: str = ""
    auth_context: dict[str, str] = Field(default_factory=dict)
    content_hash: Optional[str] = None
    status: str = "missing_sources_content"


class JsReconResult(BaseModel):
    """Output of analyzing a target's JS bundles."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=_utcnow)
    base_url: Optional[str] = Field(default=None, description="axios baseURL found in code.")
    bundles_analyzed: list[str] = Field(default_factory=list)
    routes: list[str] = Field(default_factory=list, description="Route/endpoint literals found.")
    route_methods: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "route -> HTTP methods observed calling it (from API-client call-site "
            "regex, e.g. `.put(\"/v2/profile\")`). Lets the surface builder tell a "
            "write endpoint apart from a GET-only route without an authenticated crawl."
        ),
    )
    api_methods: list[ApiMethod] = Field(
        default_factory=list,
        description=(
            "Reverse-engineered API client methods — endpoint, arguments schema, "
            "content-type, auth mechanism. This is the contract the SPA uses to talk "
            "to its backend; replay each method with the exact format it expects."
        ),
    )
    graphql_operations: list[GraphQLOperation] = Field(default_factory=list)
    self_doc_endpoints: list[SelfDocEndpoint] = Field(
        default_factory=list,
        description=(
            "Self-documenting endpoints (resource enumerate, swagger, openapi, "
            "graphql introspection) found in JS bundles. Call these FIRST — they "
            "return the full API surface the target exposes."
        ),
    )
    template_base_urls: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Variable -> resolved URL map from template-literal extraction "
            "(e.g. {'he': 'https://app.example.com/api-v2'}). Debug/reporting aid."
        ),
    )
    secrets: list[SecretHit] = Field(default_factory=list)
    source_maps: list[str] = Field(default_factory=list, description="Exposed (reachable) .map files.")
    feature_flags: list[FeatureFlag] = Field(
        default_factory=list,
        description=(
            "Feature flags detected in JS bundles (SDK calls, ENABLE_X config keys, "
            "featureFlags.X property accesses). Disabled flags are mass-assign / "
            "privilege-escalation candidates — test each as a query/body param."
        ),
    )
    hidden_params: list[HiddenParam] = Field(
        default_factory=list,
        description=(
            "Security-sensitive params (debug, is_admin, role, bypass, …) with falsy "
            "defaults found in API request payloads. Server reads these fields — "
            "test as mass-assign vectors on every POST/PUT/PATCH endpoint."
        ),
    )
    artifacts: list[JsArtifact] = Field(default_factory=list)
    source_map_references: list[JsSourceMapReference] = Field(default_factory=list)
    source_map_sources: list[JsSourceMapSource] = Field(default_factory=list)
    source_map_routes: list[str] = Field(default_factory=list)
    config_hosts: list[str] = Field(default_factory=list)
    config_objects: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)


class JsReconConfig(BaseModel):
    """Bounds for JS-bundle recon."""

    # Modern SPAs (Next.js/webpack code-splitting) routinely emit 30-60 <script> chunks,
    # and the route table / API-client / backend-host constants live in a LATE shared
    # chunk (app.example.com: the admin route table + /auth/api/v1/* were in chunk ~#20 of
    # 37). A cap of 12 fetched only the framework head and recovered 0 routes — the SPA's
    # whole attack surface went invisible and every authz/BOLA detector had nothing to
    # test. The total_timeout budget still bounds the fetch, so size the cap to cover a
    # real SPA rather than starve surface recovery.
    max_bundles: int = Field(default=60, ge=1)
    max_artifacts: int = Field(default=200, ge=1)
    max_bytes: int = Field(default=2_000_000, ge=1, description="Max bytes read per bundle.")
    max_sourcemap_bytes: int = Field(default=2_000_000, ge=1)
    max_sourcemap_sources: int = Field(default=500, ge=1)
    max_sourcemap_depth: int = Field(default=4, ge=0)
    sourcemap_parse_timeout: float = Field(default=5.0, gt=0)
    semantic_max_source_chars: int = Field(default=2_000_000, ge=1, le=10_000_000)
    semantic_max_calls: int = Field(default=20_000, ge=1, le=100_000)
    request_timeout: float = Field(default=15.0, gt=0)
    total_timeout: int = Field(default=120, ge=1)
    aggressive_secrets: bool = Field(
        default=False, description="Also run the noisy name=value secret pattern."
    )
    check_source_maps: bool = Field(default=True)
    follow_chunks: bool = Field(
        default=True,
        description="Follow lazy-loaded webpack/Next/Vite chunk references found inside a "
        "bundle (same-host, bounded by max_bundles) — recovers the API surface a "
        "<script src>-only pass misses on rich SPAs.",
    )
    scan_libraries: bool = Field(
        default=True,
        description="Run retire.js over the fetched bundles to flag known-vulnerable "
        "client-side libraries. No-op (skipped) if the 'retire' binary is absent.",
    )
    validate_secrets: bool = Field(
        default=False,
        description="Confirm each leaked secret is LIVE via a read-only call to its own "
        "provider (active egress to the third-party issuer; off by default).",
    )
