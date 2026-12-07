"""Unify every surface-discovery source into one EndpointMap.

The access-control / IDOR agent only tests endpoints it's handed. Historically
that was just the crawler's `EndpointMap`. This merges in the endpoints recovered
by **katana** (JS/headless crawl) and **jsrecon** (routes from JS bundles) so the
agent tests the *real* API surface of a SPA — which is where the serious
access-control bugs actually live.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urljoin, urlparse

from .discovery.models import (
    DiscoveryStats, Endpoint, EndpointComparison, EndpointContract, EndpointMap, EndpointObservation,
    Param, ParamLocation,
    endpoint_key, merge_endpoint, merge_endpoints,
)
from .discovery.normalizer import normalize_path
from .origin_osint import _registrable

if TYPE_CHECKING:  # avoid import cycles
    from .job_manager import JobManager
    from .models import ScanJob

# Path prefixes that already look like API/auth routes (don't re-prefix them).
_API_PREFIXES = ("/api", "/rest", "/graphql", "/auth", "/oauth", "/v1", "/v2")


def combined_endpoint_map(
    job_manager: "JobManager", job_id: str, job: "ScanJob"
) -> EndpointMap | None:
    """Build one EndpointMap for ``job`` from crawler + katana + jsrecon.

    Returns ``None`` if no surface-discovery source produced any endpoint.
    """
    discovery = job_manager.get_endpoint_map(job_id)
    base_url = discovery.base_url if discovery else job.target
    base_host = urlparse(base_url).hostname
    principals = list(discovery.principals) if discovery else []

    # Start from a stable, origin-aware copy; the stored map remains untouched.
    endpoints = merge_endpoints(
        [e.model_copy(deep=True) for e in discovery.endpoints] if discovery else [],
        base_url=base_url,
    )
    index = {endpoint_key(endpoint, base_url): endpoint for endpoint in endpoints}

    def add(method: str | None, template: str, example: str | None, raw_params,
            source: str = "unknown", *, original_url: str | None = None,
            resolved_url: str | None = None, evidence_ref: str | None = None,
            role_context: dict | None = None, route_type: str | None = None,
            contracts: list | None = None) -> None:
        method = (method or "UNKNOWN").strip().upper() or "UNKNOWN"
        resolved = resolved_url or example or urljoin(base_url.rstrip("/") + "/", template.lstrip("/"))
        params: list[Param] = []
        for raw in raw_params or []:
            if isinstance(raw, dict):
                name, location = raw.get("name"), raw.get("location", "query")
            else:
                name, location = raw, "query"
            if not name:
                continue
            try:
                params.append(Param(
                    name=str(name), location=ParamLocation(str(location).lower()),
                    type=str(raw.get("type", "unknown")) if isinstance(raw, dict) else "unknown",
                    format=raw.get("format") if isinstance(raw, dict) else None,
                    required=bool(raw.get("required", False)) if isinstance(raw, dict) else False,
                    example=raw.get("example") if isinstance(raw, dict) else None,
                    example_source=str(raw.get("example_source", "unknown"))
                    if isinstance(raw, dict) else "unknown",
                ))
            except ValueError:
                # Ignore malformed legacy locations without dropping the route.
                continue
        source = source or "unknown"
        if route_type is None:
            route_type = (
                "declared" if source in {"openapi", "schema_ingest", "swagger"}
                else "observed" if source in {"katana", "observed", "arjun"}
                else "static" if source in {"jsrecon", "gau", "paramspider", "source_map", "sourcemap"}
                else "unknown"
            )
        observation = EndpointObservation(
            source=source, route_type=route_type, method=method,
            original_url=original_url or example or template,
            resolved_url=resolved, evidence_ref=evidence_ref,
            role_context=role_context or {},
        )
        incoming_contracts = []
        for raw_contract in contracts or []:
            if isinstance(raw_contract, EndpointContract):
                incoming_contracts.append(raw_contract)
            elif isinstance(raw_contract, dict):
                incoming_contracts.append(EndpointContract.model_validate(raw_contract))
        incoming = Endpoint(
            method=method, path_template=template, examples=[example] if example else [],
            params=params, source=source, observed=route_type == "observed",
            observations=[observation], contracts=incoming_contracts,
        )
        key = endpoint_key(incoming, base_url)
        index[key] = merge_endpoint(index[key], incoming, base_url=base_url) if key in index else incoming
        endpoints[:] = [index[k] for k in sorted(index)]

    _merge_structured(job, add)
    _merge_jsrecon(job_manager, job_id, base_url, base_host, add)
    _compare_static_to_observed(endpoints, base_url)

    if not endpoints:
        return None
    return EndpointMap(
        job_id=job_id, target=base_url, base_url=base_url,
        principals=principals or ["anonymous"],
        endpoints=endpoints,
        stats=DiscoveryStats(total_endpoints=len(endpoints)),
    )


# Sources that emit a structured ``raw['endpoints_detail']`` list (concrete URLs,
# methods, params) ready to merge: katana (JS/headless crawl), schema_ingest
# (OpenAPI/Swagger contract), and the hexstrike archive-harvest fleet —
# gau/paramspider (Wayback/CommonCrawl URL+param mining) and arjun (active hidden
# parameter discovery). All feed the endpoint map / BOLA target list.
_STRUCTURED_SOURCES = ("katana", "schema_ingest", "jsrecon", "gau", "paramspider", "arjun")


def _merge_structured(job: "ScanJob", add) -> None:
    """Add endpoints from sources that already emit structured endpoint detail."""
    for result in job.results:
        for finding in result.findings:
            scanner = finding.scanner
            if scanner not in _STRUCTURED_SOURCES:
                continue
            source = "openapi" if scanner == "schema_ingest" else scanner
            role_context = finding.raw.get("role_context")
            if not role_context and str(result.scanner).startswith("deep:katana_authed:"):
                role_context = {"role": str(result.scanner).split(":", 2)[-1]}
            for d in finding.raw.get("endpoints_detail", []) or []:
                template = d.get("template", "")
                add(
                    d.get("method"), template, d.get("resolved_url") or d.get("example"),
                    d.get("parameter_details", d.get("params", [])), source=d.get("source") or source,
                    original_url=d.get("original_url") or d.get("url") or template,
                    resolved_url=d.get("resolved_url") or d.get("example"),
                    evidence_ref=d.get("evidence_ref") or finding.raw.get("evidence_ref")
                    or f"{job.job_id}:{scanner}:{finding.name}:{template}",
                    role_context=d.get("role_context") or role_context,
                    route_type=d.get("route_type"),
                    contracts=d.get("contracts", []),
                )


def _merge_jsrecon(job_manager, job_id, base_url, base_host, add) -> None:
    """Add jsrecon routes, resolving relative routes against the axios baseURL.

    Uses the HTTP method(s) recovered from the API-client call site
    (``rec.route_methods``, e.g. ``.put("/v2/profile")``) when available — this is
    what lets a write endpoint be told apart from a GET-only route without an
    authenticated crawl ever having to observe the real request. Missing call-site
    methods remain UNKNOWN; static evidence is not promoted to a GET observation.
    """
    rec = job_manager.get_js_recon(job_id)
    if rec is None:
        return
    # Keep api_base as a full URL (with host) when jsrecon resolved one — this is
    # the common SPA shape where the API lives on a subdomain (app.example.com)
    # while the target is the apex (example.com). Stripping to path-only here
    # would lose that host and silently misroute every resolved endpoint back
    # onto the apex. The registrable-domain check below (not exact-hostname) is
    # what decides same-target-ness, so the subdomain case still survives.
    api_base = (rec.base_url or "").rstrip("/")
    api_contract_operations = {
        (urlparse(str(method.endpoint or "")).path,
         str(method.http_method or "UNKNOWN").upper())
        for method in (getattr(rec, "api_methods", []) or [])
        if str(method.endpoint or "")
    }
    for route in rec.routes:
        full = _resolve_route(base_url, api_base, route)
        if full is None:
            continue
        parsed = urlparse(full)
        if base_host and parsed.hostname and _registrable(parsed.hostname) != _registrable(base_host):
            continue
        params = parse_qs(parsed.query, keep_blank_values=True).keys()
        methods = rec.route_methods.get(route) or ["UNKNOWN"]
        for method in methods:
            if (parsed.path, str(method or "UNKNOWN").upper()) in api_contract_operations:
                continue
            add(method, normalize_path(parsed.path), full, params, source="jsrecon",
                original_url=route, resolved_url=full,
                evidence_ref=f"jsrecon:{job_id}:{route}", route_type="static")

    # Rich API-client extraction carries argument names/values, body encoding and
    # authentication hints that route literals alone cannot represent.
    for api_method in getattr(rec, "api_methods", []) or []:
        raw_route = str(api_method.endpoint or "")
        if not raw_route or not (raw_route.startswith("/") or raw_route.startswith(("http://", "https://"))):
            # Keep unresolved call evidence on JsReconResult without fabricating
            # an endpoint in the canonical map.
            continue
        route = raw_route
        method_base = getattr(api_method, "base_url", None) or api_base
        full = _resolve_route(base_url, method_base, route)
        if full is None:
            continue
        parsed = urlparse(full)
        if base_host and parsed.hostname and _registrable(parsed.hostname) != _registrable(base_host):
            continue
        http_method = str(api_method.http_method or "UNKNOWN").upper()
        arguments = api_method.arguments if isinstance(api_method.arguments, dict) else {}
        path_names = {
            match.group(1) or match.group(2)
            for match in re.finditer(r"\{([^}]+)\}|\$\{([^}]+)\}", raw_route)
        }
        auth_mechanism = api_method.auth_mechanism
        query_parameters = list(getattr(api_method, "query_parameters", []) or [])
        body_fields = getattr(api_method, "body_fields", {}) or {}
        if query_parameters:
            params = [dict(param) for param in query_parameters]
            params.extend({
                "name": str(name), "location": "path" if name in path_names else "body",
                "type": "unknown", "example": value if value != "" else None,
                "example_source": "client_literal" if value != "" else "none",
            } for name, value in sorted(body_fields.items()))
        else:
            params = [
                {"name": str(name),
                 "location": ("path" if name in path_names else
                              "query" if http_method == "GET" else "body"),
                 "type": "unknown",
                 "example": value if value != "" else None,
                 "example_source": "client_literal" if value != "" else "none"}
                for name, value in sorted(arguments.items())
            ]
        request_headers = dict(getattr(api_method, "request_headers", {}) or {})
        for header_name, header_value in sorted(request_headers.items()):
            if not any(p["name"].lower() == str(header_name).lower() for p in params):
                params.append({"name": str(header_name), "location": "header", "type": "string",
                               "example": header_value,
                               "example_source": "client_literal" if header_value is not None else "none"})
        if auth_mechanism and ":" in auth_mechanism:
            auth_location, auth_name = auth_mechanism.split(":", 1)
            if auth_location in {"header", "cookie"} and auth_name and not any(
                param["name"].lower() == auth_name.lower() for param in params
            ):
                params.append({
                    "name": auth_name, "location": auth_location, "type": "string",
                    "example_source": "client_auth_hint",
                })
        content_type = str(api_method.content_type or "json").lower()
        media_type = {
            "json": "application/json", "form": "application/x-www-form-urlencoded",
            "multipart": "multipart/form-data",
        }.get(content_type, content_type)
        body_arguments = dict(body_fields) or {
            param["name"]: arguments[param["name"]]
            for param in params if param["location"] == "body" and param["name"] in arguments
        }
        contract = EndpointContract(
            source="jsrecon", route_template=raw_route,
            summary=str(api_method.name or "") or None,
            parameters=[Param.model_validate(param) for param in params],
            request_content=(
                {media_type: {"encoding": content_type, "arguments": body_arguments,
                              "headers": request_headers}}
                if http_method not in {"GET", "HEAD", "OPTIONS"} and content_type != "none" else {}
            ),
            security_requirements=[{"mechanism": auth_mechanism}] if auth_mechanism else [],
            evidence_ref=(
                f"js-api-method:{job_id}:{api_method.location}:"
                f"{(getattr(api_method, 'source_span', {}) or {}).get('start', 'legacy')}:"
                f"{api_method.name}:{raw_route}"
            ),
            client_id=getattr(api_method, "client_id", None),
            confidence=getattr(api_method, "confidence", "medium"),
            source_span=getattr(api_method, "source_span", {}) or {},
            unresolved_expressions=getattr(api_method, "unresolved_expressions", []) or [],
            request_headers=request_headers,
        )

        add(
            http_method, normalize_path(parsed.path), full, params, source="jsrecon",
            original_url=raw_route, resolved_url=full,
            evidence_ref=contract.evidence_ref, route_type="static", contracts=[contract],
        )


def _compare_static_to_observed(endpoints: list[Endpoint], base_url: str) -> None:
    """Attach deterministic static-vs-traffic comparisons without replacing either."""
    from collections import defaultdict
    import hashlib

    groups = defaultdict(list)
    for endpoint in endpoints:
        scheme, host, port, _, path = endpoint_key(endpoint, base_url)
        groups[(scheme, host, port, path)].append(endpoint)
    for group_key, rows in groups.items():
        static_rows = [(endpoint, contract) for endpoint in rows for contract in endpoint.contracts
                       if contract.source == "jsrecon" and contract.evidence_ref]
        observed_rows = [(endpoint, observation) for endpoint in rows
                         for observation in endpoint.observations
                         if observation.route_type == "observed"]
        for static_endpoint, contract in static_rows:
            for observed_endpoint, observation in observed_rows:
                observed_ref = observation.evidence_ref or f"{observation.source}:{observation.resolved_url}"
                differences = []
                if static_endpoint.method != observed_endpoint.method:
                    differences.append("method_mismatch")
                static_query = {param.name for param in contract.parameters
                                if param.location == ParamLocation.QUERY}
                observed_query = {param.name for param in observed_endpoint.params
                                  if param.location == ParamLocation.QUERY}
                if static_query and observed_query and static_query != observed_query:
                    differences.append("query_parameters_mismatch")
                static_body = {
                    str(name) for variant in contract.request_content.values()
                    if isinstance(variant, dict)
                    for name in (variant.get("arguments", {}) or {})
                }
                observed_body = set((observed_endpoint.example_body or {}).keys())
                if static_body and observed_body and static_body != observed_body:
                    differences.append("body_fields_mismatch")
                static_media = set(contract.request_content)
                observed_headers = observed_endpoint.example_headers or {}
                observed_media = str(next((v for k, v in observed_headers.items()
                                           if str(k).lower() == "content-type"), "")).split(";", 1)[0].lower()
                if static_media and observed_media and observed_media not in static_media:
                    differences.append("content_type_mismatch")
                digest = hashlib.sha256(
                    f"{group_key}|{contract.evidence_ref}|{observed_ref}".encode()
                ).hexdigest()[:20]
                comparison = EndpointComparison(
                    comparison_id=f"api-compare:{digest}",
                    static_evidence_ref=contract.evidence_ref,
                    observed_evidence_refs=[observed_ref],
                    client_id=contract.client_id,
                    static_method=static_endpoint.method,
                    observed_methods=[observed_endpoint.method],
                    differences=sorted(differences),
                )
                for endpoint in {id(static_endpoint): static_endpoint,
                                 id(observed_endpoint): observed_endpoint}.values():
                    endpoint.comparisons = [
                        row for row in endpoint.comparisons
                        if row.comparison_id != comparison.comparison_id
                    ] + [comparison]


def surface_health(job_manager: "JobManager", job_id: str, job: "ScanJob") -> dict:
    """Diagnose whether the built-in crawler actually reached the target.

    A scan can look "clean" for the wrong reason: the internal HTTP client gets
    blocked or times out (heavy page, bot-filter, TLS quirk) and produces an
    empty/errored surface, while the external Go recon tools (katana) reach the
    same host fine. When that happens every authz detector tests an empty surface
    and reports nothing — a *blind* scan masquerading as a clean one.

    ``blind_internal_probe`` is True when the crawler fetched **zero** live
    endpoints (every access result has no status code) yet katana recovered some.
    """
    discovery = job_manager.get_endpoint_map(job_id)
    disc_eps = list(discovery.endpoints) if discovery else []
    disc_live = sum(
        1
        for e in disc_eps
        if any(getattr(ra, "status_code", None) is not None for ra in e.access.values())
    )
    recon = 0
    for result in job.results:
        for finding in result.findings:
            if finding.scanner in _STRUCTURED_SOURCES:
                recon += len(finding.raw.get("endpoints_detail", []) or [])
    return {
        "discovery_endpoints": len(disc_eps),
        "discovery_live_endpoints": disc_live,
        "recon_endpoints": recon,
        "blind_internal_probe": disc_live == 0 and recon > 0,
    }


def _resolve_route(base_url: str, api_base: str, route: str) -> str | None:
    """Turn a route literal into an absolute URL on the target host.

    Bare relative routes (e.g. ``/events``) are resolved against the axios
    ``baseURL`` (e.g. ``/api`` → ``/api/events``); already-API/absolute routes
    are used as-is.
    """
    if not route:
        return None
    if route.startswith(("http://", "https://")):
        return route
    if not route.startswith("/"):
        return None
    if api_base:
        api_parsed = urlparse(api_base)
        if route.startswith(_API_PREFIXES):
            # A resolved API base may identify a separate origin (or port). Keep
            # that origin even when the route itself is already API-prefixed.
            if api_parsed.scheme and api_parsed.netloc:
                api_origin = api_parsed._replace(path="", params="", query="", fragment="").geturl()
                return urljoin(api_origin.rstrip("/") + "/", route.lstrip("/"))
        else:
            if api_parsed.scheme and api_parsed.netloc:
                return api_base.rstrip("/") + route
            route = f"{api_base}{route}"
    return urljoin(base_url, route)
