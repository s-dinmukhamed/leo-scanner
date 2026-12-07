"""Top-level schema ingestion: document → typed ``EndpointMap`` + authz-replay links.

The output is deliberately shaped to flow straight into the *existing* engines:
the ``EndpointMap`` (with concrete, in-scope example URLs) is what the
access-control / IDOR agent already consumes, and the producer→consumer links are
the seeds an authz-replay/BOLA pass walks. No new probing code — this turns a
contract into work the proven agents can do.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urljoin, urlsplit

import yaml

from ..access_control.heuristics import is_id_like
from ..discovery.models import (
    DiscoveryStats,
    Endpoint,
    EndpointContract,
    EndpointObservation,
    EndpointMap,
    Param,
    ParamLocation,
)
from ..discovery.normalizer import normalize_path
from . import graphql, openapi
from .models import (
    GraphQLOperation,
    ParamLoc,
    ParsedEndpoint,
    ProducerConsumerLink,
    SchemaIngestResult,
    SchemaIngestStats,
    SchemaParam,
)

#: Stable synthetic id used when the spec gives no example. Numeric so the path
#: normalizer collapses it to ``{id}`` (keeps templates uniform with the crawler).
_SYNTH_ID = "1"
_SYNTH_UUID = "00000000-0000-0000-0000-000000000001"
_PATH_VAR_RE = re.compile(r"\{([^}]+)\}")


class SchemaIngestError(ValueError):
    """Raised when a document can't be parsed as a supported schema."""


def load_document(text: str) -> dict:
    """Parse a spec document from JSON or YAML text (YAML is a JSON superset)."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SchemaIngestError(f"not valid JSON/YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise SchemaIngestError("schema document is not a mapping")
    return data


def ingest_document(
    spec: dict, *, job_id: str, target: str,
    external_documents: dict[str, dict] | None = None,
    document_url: str = "", graphql_endpoint: str | None = None,
) -> SchemaIngestResult:
    """Ingest an already-parsed spec ``dict`` against the in-scope ``target`` host.

    Dispatches on document shape: OpenAPI 3.x / Swagger 2.0, or a GraphQL
    introspection result (``{"data": {"__schema": ...}}``).
    """
    fmt = openapi.detect_format(spec)
    if fmt is None:
        if graphql.detect_graphql(spec) == "introspection":
            return _graphql_result(
                graphql.parse_introspection(spec), job_id=job_id, target=target,
                graphql_endpoint=graphql_endpoint,
            )
        raise SchemaIngestError(
            "unrecognised schema (expected OpenAPI 3.x, Swagger 2.0, or GraphQL)"
        )
    parsed = openapi.parse(spec, fmt, external_documents=external_documents,
                           document_url=document_url)
    base_url = _scope_base(target)
    endpoints = [
        _to_endpoint(p, base_url, evidence_ref=f"schema_ingest:{job_id}:{p.method}:{p.path}")
        for p in parsed
    ]
    links = build_links(parsed)
    emap = EndpointMap(
        job_id=job_id,
        target=base_url,
        base_url=base_url,
        principals=["anonymous"],
        endpoints=endpoints,
        stats=DiscoveryStats(total_endpoints=len(endpoints)),
    )
    gap_rows = []
    for endpoint in parsed:
        for gap in endpoint.gaps:
            row = {"source": document_url or "inline", **gap}
            if row not in gap_rows:
                gap_rows.append(row)
    stats = SchemaIngestStats(
        spec_format=fmt,
        paths=len(spec.get("paths") or {}),
        operations=len(parsed),
        endpoints=len(endpoints),
        links=len(links),
        gaps=len(gap_rows),
    )
    return SchemaIngestResult(
        job_id=job_id, target=base_url, endpoint_map=emap, links=links, stats=stats,
        gaps=gap_rows,
    )


def ingest_text(
    text: str, *, job_id: str, target: str,
    external_documents: dict[str, dict] | None = None,
    document_url: str = "", graphql_endpoint: str | None = None,
) -> SchemaIngestResult:
    """Parse ``text`` (JSON/YAML spec or GraphQL SDL) and ingest it.

    OpenAPI/Swagger/GraphQL-introspection are JSON/YAML mappings; GraphQL **SDL**
    is plain text (not a mapping), so it's detected before structured parsing.
    """
    try:
        doc = load_document(text)
    except SchemaIngestError:
        doc = None
    if doc is not None:
        return ingest_document(
            doc, job_id=job_id, target=target,
            external_documents=external_documents, document_url=document_url,
            graphql_endpoint=graphql_endpoint,
        )
    if graphql.detect_graphql(text) == "sdl":
        return _graphql_result(graphql.parse_sdl(text), job_id=job_id, target=target,
                               graphql_endpoint=graphql_endpoint)
    raise SchemaIngestError(
        "unrecognised schema (expected OpenAPI 3.x, Swagger 2.0, or GraphQL SDL)"
    )


def _graphql_result(
    ops: list[GraphQLOperation], *, job_id: str, target: str,
    graphql_endpoint: str | None = None,
) -> SchemaIngestResult:
    """Build a result from parsed GraphQL operations.

    GraphQL is not GET-probeable by the access-control agent (every call is a POST
    body), so the endpoint map carries only the informational ``POST /graphql``
    node (the GET-only agent skips it); the real surface is ``graphql_operations``
    + producer→consumer links + ready-to-POST documents.
    """
    base_url = _scope_base(target)
    links = graphql.build_graphql_links(ops)
    graphql_url = graphql_endpoint or urljoin(base_url + "/", "graphql")
    parsed_url = urlsplit(graphql_url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise SchemaIngestError("GraphQL endpoint must be an absolute HTTP(S) URL")
    graphql_path = parsed_url.path or "/"
    graphql_params = [
        Param(
            name=arg.name, location=ParamLocation.BODY, type=arg.type,
            required=arg.required, example_source="synthetic" if arg.id_like else "none",
        )
        for op in ops for arg in op.args
    ]
    graphql_contracts = [
        EndpointContract(
            source="schema_ingest", route_template=graphql_path, operation_id=op.name,
            summary=op.kind, parameters=[
                Param(
                    name=arg.name, location=ParamLocation.BODY, type=arg.type,
                    required=arg.required,
                    example_source="synthetic" if arg.id_like else "none",
                ) for arg in op.args
            ],
            request_content={"application/json": {
                "operation_kind": op.kind, "document": op.document,
                "example_source": "synthetic",
                "arguments": [arg.model_dump(mode="json") for arg in op.args],
            }},
            responses={"graphql": {
                "return_type": op.return_type,
                "id_fields": op.returns_id_fields,
            }},
            evidence_ref=f"schema_ingest:{job_id}:graphql:{op.kind}:{op.name}",
        )
        for op in ops
    ]
    endpoint = Endpoint(
        method="POST", path_template=graphql_path, examples=[graphql_url],
        params=graphql_params, source="schema_ingest",
        observations=[EndpointObservation(
            source="schema_ingest", route_type="declared", method="POST",
            original_url=graphql_path, resolved_url=graphql_url,
            evidence_ref=f"schema_ingest:{job_id}:graphql:{op.kind}:{op.name}",
        ) for op in ops] or [EndpointObservation(
            source="schema_ingest", route_type="declared", method="POST",
            original_url=graphql_path, resolved_url=graphql_url,
            evidence_ref=f"schema_ingest:{job_id}:POST:/graphql",
        )],
        contracts=graphql_contracts,
    )
    emap = EndpointMap(
        job_id=job_id, target=base_url, base_url=base_url, principals=["anonymous"],
        endpoints=[endpoint], stats=DiscoveryStats(total_endpoints=1),
    )
    stats = SchemaIngestStats(
        spec_format="graphql", operations=len(ops), endpoints=1,
        links=len(links), graphql_operations=len(ops),
    )
    return SchemaIngestResult(
        job_id=job_id, target=base_url, endpoint_map=emap, links=links,
        graphql_operations=ops, stats=stats,
    )


def _scope_base(target: str) -> str:
    """Return ``scheme://host[:port]`` for ``target`` — examples never leave it."""
    parts = urlsplit(target if "://" in target else f"https://{target}")
    return f"{parts.scheme}://{parts.netloc}"


def _example_value(param: SchemaParam) -> str:
    """Concrete probe value, using a contract value or a marked synthetic fallback."""
    if param.example is not None:
        return str(param.example)
    if param.type in ("integer", "number"):
        return _SYNTH_ID
    if param.format == "uuid" or "uuid" in param.name.lower():
        return _SYNTH_UUID
    if is_id_like(param.name):
        return _SYNTH_ID
    return "example"


def _to_endpoint(
    p: ParsedEndpoint, base_url: str, *, evidence_ref: str | None = None,
) -> Endpoint:
    """Project a parsed operation into a discovery :class:`Endpoint`.

    Builds a concrete example URL (path params substituted, id-like query params
    appended) on the in-scope host, then derives the path template by normalizing
    that example — so a schema endpoint dedups against a crawled one.
    """
    path_params = {pp.name: pp for pp in p.params if pp.location is ParamLoc.PATH}

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        param = path_params.get(name) or SchemaParam(name=name, location=ParamLoc.PATH)
        return _example_value(param)

    concrete_path = _PATH_VAR_RE.sub(_sub, p.path)

    query_params = [pp for pp in p.params if pp.location is ParamLoc.QUERY]
    id_query = [pp for pp in query_params if is_id_like(pp.name)]
    query_str = "&".join(f"{pp.name}={_example_value(pp)}" for pp in id_query)
    example = urljoin(base_url + "/", concrete_path.lstrip("/"))
    if query_str:
        example = f"{example}?{query_str}"

    # The example is a probe value, not the operation's identity.  Normalizing
    # it would turn a named string placeholder into a literal ``/example``.
    template = normalize_path(p.path) or p.path
    params = [
        Param(
            name=pp.name, location=ParamLocation(pp.location.value), type=pp.type,
            format=pp.format, required=pp.required,
            example=pp.example if pp.example is not None else _example_value(pp),
            example_source=pp.example_source if pp.example is not None else "synthetic",
        )
        for pp in p.params
    ]
    contract = EndpointContract(
        source="openapi", route_template=p.path, operation_id=p.operation_id,
        summary=p.summary, parameters=params, request_content=p.request_content, responses=p.responses,
        security_requirements=p.security_requirements, evidence_ref=evidence_ref,
        server_variants=p.server_variants, gaps=p.gaps,
    )
    resolved_template = urljoin(base_url + "/", p.path.lstrip("/"))
    return Endpoint(
        method=p.method,
        path_template=template,
        params=params,
        examples=[example],
        source="openapi",
        observations=[EndpointObservation(
            source="openapi", route_type="declared", method=p.method,
            original_url=p.path, resolved_url=resolved_template,
            evidence_ref=evidence_ref or f"openapi:{p.method}:{p.path}",
        )],
        contracts=[contract],
    )


def _resource_of(path: str) -> Optional[str]:
    """Collection path of an item endpoint: ``/users/{id}`` → ``/users``.

    ``None`` when the path doesn't end in a parameter (not an item endpoint).
    """
    if not path.endswith("}"):
        return None
    return path[: path.rfind("/{")] or "/"


def _norm(name: str) -> str:
    """Normalize an identifier for matching: lowercase, drop separators."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def build_links(parsed: list[ParsedEndpoint]) -> list[ProducerConsumerLink]:
    """Derive producer→consumer identifier flows across operations.

    Two complementary signals:

    * **resource-path match** — an operation on ``/orders`` (the collection)
      *produces* order ids; ``GET /orders/{id}`` *consumes* one. The canonical
      BOLA pairing, robust to field-naming.
    * **field-name match** — an operation whose response field name equals a
      consumer's parameter name (``orderId`` produced, ``?orderId=`` consumed).
    """
    consumers: list[tuple[ParsedEndpoint, SchemaParam]] = []
    for ep in parsed:
        for prm in ep.params:
            if prm.location in (ParamLoc.PATH, ParamLoc.QUERY) and is_id_like(prm.name):
                consumers.append((ep, prm))

    # Index producers by collection path and by produced field name.
    by_resource: dict[str, list[ParsedEndpoint]] = {}
    by_field: dict[str, list[ParsedEndpoint]] = {}
    for ep in parsed:
        if not ep.produces:
            continue
        by_resource.setdefault(ep.path.rstrip("/"), []).append(ep)
        for field in ep.produces:
            by_field.setdefault(_norm(field), []).append(ep)

    links: list[ProducerConsumerLink] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(prod: ParsedEndpoint, cons: ParsedEndpoint, prm: SchemaParam, reason: str):
        prod_sig = f"{prod.method} {prod.path}"
        cons_sig = f"{cons.method} {cons.path}"
        if prod_sig == cons_sig:
            return
        key = (prod_sig, cons_sig, prm.name)
        if key in seen:
            return
        seen.add(key)
        links.append(ProducerConsumerLink(
            identifier=prm.name, producer=prod_sig, consumer=cons_sig,
            via=prm.location, param=prm.name, reason=reason,
        ))

    for cons, prm in consumers:
        resource = _resource_of(cons.path) if prm.location is ParamLoc.PATH else None
        if resource is not None:
            for prod in by_resource.get(resource.rstrip("/"), []):
                _add(prod, cons, prm, "resource-path match")
        for prod in by_field.get(_norm(prm.name), []):
            _add(prod, cons, prm, "field-name match")
    return links
