"""Parse an OpenAPI 3.x / Swagger 2.0 document into typed :class:`ParsedEndpoint`s.

Dependency-light: the document is already a ``dict`` (the ingester loads JSON/YAML).
This module only walks it — resolving ``$ref``, merging ``allOf``, unwrapping array
``items`` — to recover, per operation, the typed parameters and the response field
names that look like object identifiers.
"""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urldefrag, unquote, urljoin, urlsplit

from ..access_control.heuristics import is_id_like
from .models import ParamLoc, ParsedEndpoint, SchemaParam

_HTTP_METHODS = ("get", "post", "put", "patch", "delete")
#: Cap on how deep we walk a response schema looking for id fields (avoids cycles
#: and runaway recursion on self-referential specs).
_MAX_SCHEMA_DEPTH = 4
_MAX_REFERENCE_EXPANSIONS = 4096
_MAX_SERVER_VARIANTS = 48


def detect_format(spec: dict) -> Optional[str]:
    """Return ``"openapi3"`` / ``"swagger2"`` / ``None`` for a parsed document."""
    if not isinstance(spec, dict):
        return None
    if str(spec.get("openapi", "")).startswith("3"):
        return "openapi3"
    if str(spec.get("swagger", "")).startswith("2"):
        return "swagger2"
    return None


def base_path(spec: dict, fmt: str) -> str:
    """Extract the path prefix every operation is relative to.

    Swagger 2 uses a top-level ``basePath``; OpenAPI 3 puts it in the (possibly
    relative) first ``servers[].url``. Only the *path* component is used — the host
    is always the in-scope target the ingester is given, never the spec's host.
    """
    if fmt == "swagger2":
        return (spec.get("basePath") or "").rstrip("/")
    variants = _server_variants(spec.get("servers"), "")
    return (urlsplit(variants[0]["url"]).path.rstrip("/") if variants else "")


def parse(spec: dict, fmt: str, *, external_documents: dict[str, dict] | None = None,
          document_url: str = "") -> list[ParsedEndpoint]:
    """Lift every operation in ``spec`` into a :class:`ParsedEndpoint`."""
    resolver = _RefResolver(spec, external_documents or {}, document_url=document_url)
    endpoints: list[ParsedEndpoint] = []
    for raw_path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        # Resolve Path Item references as a whole, but leave ordinary operation
        # trees intact so each nested schema is resolved with its own document
        # base exactly once by the parameter/request/response walker.
        if isinstance(item.get("$ref"), str):
            item = resolver.resolve(item, base_uri=document_url)
        path_servers = item.get("servers") or spec.get("servers") or []
        servers = _server_variants(path_servers, document_url)
        if not servers:
            servers = [{"url": "", "variables": {}, "source": "default"}]
        shared = item.get("parameters") or []  # path-level params apply to every op
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            effective_servers = _server_variants(
                op.get("servers") or path_servers, document_url,
            ) or servers
            effective_prefixes = _server_path_prefixes(effective_servers)
            params = _operation_params(op, shared, fmt, resolver)
            produces = _response_id_fields(op, fmt, resolver)
            gaps = _operation_gaps(op, raw_path, effective_servers, resolver)
            for prefix, server_variant in zip(effective_prefixes, effective_servers):
                endpoints.append(ParsedEndpoint(
                    method=method.upper(),
                    path=f"{prefix}{raw_path}",
                    params=params,
                    produces=produces,
                    summary=str(op.get("summary") or op.get("operationId") or ""),
                    operation_id=op.get("operationId"),
                    request_content=_request_content(spec, op, fmt, resolver, shared),
                    responses=_response_contract(op, fmt, resolver),
                    security_requirements=[dict(item) for item in (
                        (op["security"] if "security" in op else spec.get("security")) or []
                    ) if isinstance(item, dict)],
                    server_variants=[server_variant], gaps=gaps,
                ))
    return endpoints


def _server_variants(servers: Any, document_url: str) -> list[dict[str, Any]]:
    """Expand bounded server variable values while retaining declared templates."""
    if not isinstance(servers, list):
        return []
    variants: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict) or not isinstance(server.get("url"), str):
            continue
        template = server["url"]
        variables = server.get("variables") if isinstance(server.get("variables"), dict) else {}
        values = [template]
        truncated = False
        for name, descriptor in variables.items():
            if not isinstance(descriptor, dict):
                continue
            options = descriptor.get("enum")
            if isinstance(options, list) and len(options) > _MAX_SERVER_VARIANTS:
                truncated = True
            choices = [str(value) for value in options[:_MAX_SERVER_VARIANTS]
                       if value is not None] if isinstance(options, list) and options else []
            if not choices and descriptor.get("default") is not None:
                choices = [str(descriptor["default"])]
            if not choices:
                continue
            values = [value.replace("{" + str(name) + "}", choice)
                      for value in values for choice in choices]
            if len(values) > _MAX_SERVER_VARIANTS:
                truncated = True
                values = values[:_MAX_SERVER_VARIANTS]
        for value in values:
            absolute = urljoin(document_url, value) if document_url else value
            variants.append({
                "url": absolute, "template": template,
                "variables": {str(k): dict(v) for k, v in variables.items()
                              if isinstance(v, dict)},
                **({"expansion_truncated": True} if truncated else {}),
            })
    return variants


def _server_path_prefixes(servers: list[dict[str, Any]]) -> list[str]:
    # Keep the one-to-one alignment with server declarations. De-duplicating
    # only by path silently dropped servers that shared a prefix.
    return [urlsplit(str(server.get("url") or "")).path.rstrip("/")
            for server in servers] or [""]


def _operation_gaps(op: dict, path: str, servers: list[dict], resolver) -> list[dict]:
    gaps = list(resolver.gaps)
    if any(server.get("expansion_truncated") for server in servers):
        gaps.append({"feature": "server_variables", "reason": "server_variant_limit", "path": path})
    if op.get("callbacks"):
        gaps.append({"feature": "callbacks", "reason": "callback_routes_not_expanded", "path": path})
    if op.get("webhooks"):
        gaps.append({"feature": "webhooks", "reason": "webhook_routes_not_expanded", "path": path})
    if any("{" in str(server.get("template", "")) for server in servers):
        gaps.append({"feature": "server_variables", "reason": "template_retained_with_bounded_values", "path": path})
    for schema in _walk_schemas(op):
        for feature in (
            "not", "if", "then", "else", "discriminator", "dependentSchemas",
            "patternProperties", "propertyNames", "prefixItems", "unevaluatedItems",
            "unevaluatedProperties", "contentEncoding", "contentMediaType",
            "additionalProperties",
        ):
            if feature in schema:
                gaps.append({"feature": feature, "reason": "schema_construct_retained_not_interpreted", "path": path})
    seen = set()
    return [row for row in gaps if not ((row.get("feature"), row.get("path"), row.get("reference")) in seen
                                       or seen.add((row.get("feature"), row.get("path"), row.get("reference"))))]


def _walk_schemas(value: Any):
    if isinstance(value, dict):
        if any(key in value for key in ("properties", "allOf", "oneOf", "anyOf", "$ref")):
            yield value
        for child in value.values():
            yield from _walk_schemas(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_schemas(child)


class _RefResolver:
    """Resolve local and supplied external refs with JSON Pointer and hard bounds."""

    def __init__(self, spec: dict, external_documents: dict[str, dict] | None = None,
                 *, document_url: str = "") -> None:
        self._spec = spec
        self._document_url = document_url
        self._external = {urldefrag(urljoin(document_url, key))[0]: value
                          for key, value in (external_documents or {}).items()}
        self.gaps: list[dict] = []
        self._expansions = 0

    @staticmethod
    def _pointer(document: Any, fragment: str) -> Any:
        if not fragment:
            return document
        if not fragment.startswith("/"):
            return None
        node = document
        decoded_fragment = unquote(fragment)
        for encoded in decoded_fragment[1:].split("/"):
            token = encoded.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict):
                node = node.get(token)
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                return None
        return node

    def _resolve_ref(self, ref: str, base_uri: str, seen: frozenset[str], depth: int) -> Any:
        absolute = urljoin(base_uri, ref) if base_uri else ref
        document_uri, fragment = urldefrag(absolute)
        key = absolute
        if key in seen:
            self.gaps.append({"feature": "$ref", "reason": "cyclic_reference", "reference": ref})
            # Keep the origin document on an unresolved relative reference. The
            # returned tree can be revisited by downstream compatibility walkers.
            return {"$ref": absolute}
        self._expansions += 1
        if self._expansions > _MAX_REFERENCE_EXPANSIONS or depth >= _MAX_SCHEMA_DEPTH * 4:
            self.gaps.append({"feature": "$ref", "reason": "reference_expansion_limit", "reference": ref})
            return {"$ref": absolute}
        if not document_uri or document_uri == self._document_url:
            document = self._spec
        else:
            document = self._external.get(document_uri)
        if document is None:
            self.gaps.append({"feature": "$ref", "reason": "external_document_not_loaded", "reference": ref})
            return {"$ref": absolute}
        target = self._pointer(document, fragment)
        if target is None:
            self.gaps.append({"feature": "$ref", "reason": "pointer_not_found", "reference": ref})
            return {"$ref": absolute}
        next_base = document_uri or base_uri
        resolved = self._resolve_tree(target, next_base, seen | {key}, depth + 1)
        return resolved

    def _resolve_tree(self, value: Any, base_uri: str, seen: frozenset[str], depth: int) -> Any:
        if depth >= _MAX_SCHEMA_DEPTH * 4:
            self.gaps.append({"feature": "$ref", "reason": "reference_depth_limit"})
            return value
        if isinstance(value, list):
            return [self._resolve_tree(child, base_uri, seen, depth + 1) for child in value]
        if not isinstance(value, dict):
            return value
        ref = value.get("$ref")
        if isinstance(ref, str):
            target = self._resolve_ref(ref, base_uri, seen, depth + 1)
            siblings = {key: child for key, child in value.items() if key != "$ref"}
            if isinstance(target, dict):
                target = {**target, **siblings}
            return target
        return {key: self._resolve_tree(child, base_uri, seen, depth + 1)
                for key, child in value.items()}

    def resolve(self, schema: Any, _seen: Optional[frozenset] = None,
                *, base_uri: str | None = None) -> dict:
        """Return a bounded resolved copy; cyclic or missing refs remain explicit."""
        # Bound one expansion tree, not every independent operation in a spec.
        # Otherwise a large API exhausts the counter and loses later contracts.
        self._expansions = 0
        resolved = self._resolve_tree(schema, base_uri or self._document_url, _seen or frozenset(), 0)
        return resolved if isinstance(resolved, dict) else {}


def _coerce_type(schema: dict) -> tuple[str, Optional[str]]:
    """Return ``(type, format)`` from a (already $ref-resolved) schema object."""
    typ = schema.get("type")
    if isinstance(typ, list):  # OpenAPI 3.1 nullable union, e.g. ["integer","null"]
        typ = next((t for t in typ if t != "null"), "string")
    return str(typ or "string"), schema.get("format")


def _example_with_source(schema: dict, param: dict) -> tuple[Any, str]:
    """Return one schema value plus whether it came from example/default/enum."""
    for src in (param, schema):
        if "example" in src and src["example"] is not None:
            return src["example"], "declared_example"
        if "default" in src and src["default"] is not None:
            return src["default"], "declared_default"
        enum = src.get("enum")
        if isinstance(enum, list) and enum:
            return enum[0], "declared_enum"
    return None, "none"


def _operation_params(
    op: dict, shared: list, fmt: str, resolver: _RefResolver
) -> list[SchemaParam]:
    """Collect typed path/query/header params + flattened request-body fields."""
    out: list[SchemaParam] = []
    seen: set[tuple[str, str]] = set()

    for raw in [*shared, *(op.get("parameters") or [])]:
        p = resolver.resolve(raw) if isinstance(raw, dict) and "$ref" in raw else raw
        if not isinstance(p, dict):
            continue
        loc = p.get("in")
        if loc == "body":  # Swagger 2 body parameter — flatten its schema's props
            for name, typ, fmt2, ex, ex_source, required in _schema_fields(p.get("schema", {}), resolver):
                key = (name, "body")
                if key not in seen:
                    seen.add(key)
                    out.append(SchemaParam(name=name, location=ParamLoc.BODY, type=typ,
                                           format=fmt2, example=ex, example_source=ex_source,
                                           required=required))
            continue
        if loc == "formData":
            typ, fmt2 = _coerce_type(p)
            example, example_source = _example_with_source(p, {})
            key = (p.get("name", ""), "body")
            if key[0] and key not in seen:
                seen.add(key)
                out.append(SchemaParam(
                    name=key[0], location=ParamLoc.BODY, type=typ, format=fmt2,
                    required=bool(p.get("required", False)), example=example,
                    example_source=example_source,
                ))
            continue
        if loc not in ("path", "query", "header", "cookie"):
            continue
        # OpenAPI 3 nests type info under "schema"; Swagger 2 puts it inline.
        schema = resolver.resolve(p.get("schema", {})) if fmt == "openapi3" else p
        typ, fmt2 = _coerce_type(schema)
        key = (p.get("name", ""), loc)
        if not key[0] or key in seen:
            continue
        seen.add(key)
        example, example_source = _example_with_source(schema, p)
        out.append(SchemaParam(
            name=p["name"], location=ParamLoc(loc), type=typ, format=fmt2,
            required=bool(p.get("required", loc == "path")),
            example=example, example_source=example_source,
        ))

    # OpenAPI 3 request body.
    body = op.get("requestBody")
    if isinstance(body, dict):
        body = resolver.resolve(body) if "$ref" in body else body
        for media in (body.get("content") or {}).values():
            for name, typ, fmt2, ex, ex_source, required in _schema_fields(media.get("schema", {}), resolver):
                key = (name, "body")
                if key not in seen:
                    seen.add(key)
                    out.append(SchemaParam(name=name, location=ParamLoc.BODY, type=typ,
                                           format=fmt2, example=ex, example_source=ex_source,
                                           required=required))
    return out


def _merge_all_of(schema: dict, resolver: _RefResolver) -> dict:
    """Resolve a schema and shallow-merge any ``allOf`` branches' properties."""
    schema = resolver.resolve(schema)
    composition = [key for key in ("allOf", "oneOf", "anyOf") if key in schema]
    if not composition:
        return schema
    # The complete variants remain in the contract; this flattened view only
    # keeps the legacy parameter list useful for object-shaped alternatives.
    merged: dict = {key: value for key, value in schema.items()
                    if key not in {"allOf", "oneOf", "anyOf"}}
    merged.setdefault("type", "object")
    merged.setdefault("properties", {})
    merged.setdefault("required", [])
    for branch in schema.get("allOf", []) if isinstance(schema.get("allOf"), list) else []:
        b = _merge_all_of(branch, resolver) if isinstance(branch, dict) else {}
        merged["properties"].update(b.get("properties", {}))
        merged["required"].extend(name for name in b.get("required", [])
                                   if name not in merged["required"])
    for key in ("oneOf", "anyOf"):
        branches = schema.get(key) if isinstance(schema.get(key), list) else []
        resolved = [_merge_all_of(branch, resolver) for branch in branches
                    if isinstance(branch, dict)]
        for branch in resolved:
            merged["properties"].update(branch.get("properties", {}))
        if resolved:
            common_required = set(resolved[0].get("required", []))
            for branch in resolved[1:]:
                common_required.intersection_update(branch.get("required", []))
            merged["required"].extend(name for name in sorted(common_required)
                                       if name not in merged["required"])
    merged["properties"].update(schema.get("properties", {}))
    merged["required"].extend(name for name in schema.get("required", []) if name not in merged["required"])
    return merged


def _schema_fields(
    schema: Any, resolver: _RefResolver
) -> list[tuple[str, str, Optional[str], Any, str, bool]]:
    """Return typed/example/required details for object schema properties."""
    s = _merge_all_of(schema, resolver)
    if s.get("type") == "array" or "items" in s:
        s = _merge_all_of(s.get("items", {}), resolver)
    out = []
    required_names = set(s.get("required") or [])
    for name, prop in (s.get("properties") or {}).items():
        rp = resolver.resolve(prop) if isinstance(prop, dict) else {}
        typ, fmt = _coerce_type(rp)
        example, example_source = _example_with_source(rp, {})
        out.append((name, typ, fmt, example, example_source, name in required_names))
    return out


def _request_content(
    spec: dict, op: dict, fmt: str, resolver: _RefResolver, shared: list | None = None,
) -> dict[str, Any]:
    """Retain every request media type and its body schema/required flag."""
    if fmt == "swagger2":
        body = next((p for p in [*(shared or []), *(op.get("parameters") or [])]
                     if p.get("in") == "body"), None)
        form_params = [p for p in [*(shared or []), *(op.get("parameters") or [])]
                       if p.get("in") == "formData"]
        if body and "$ref" in body:
            body = resolver.resolve(body)
        if not body and not form_params:
            return {}
        schema = body.get("schema", {}) if body else {
            "type": "object",
            "properties": {
                p.get("name", ""): {k: v for k, v in p.items() if k in {"type", "format", "items", "enum"}}
                for p in form_params if p.get("name")
            },
            "required": [p["name"] for p in form_params if p.get("required") and p.get("name")],
        }
        return {
            str(content_type): {
                "required": bool(body.get("required", False)) if body else any(
                    p.get("required") for p in form_params
                ),
                "schema": schema,
                "resolved_schema": resolver.resolve(schema),
            }
            for content_type in (op.get("consumes") or spec.get("consumes") or ["application/json"])
        }
    body = op.get("requestBody")
    if not isinstance(body, dict):
        return {}
    body = resolver.resolve(body) if "$ref" in body else body
    return {
        str(content_type): {
            "required": bool(body.get("required", False)),
            "description": body.get("description"),
            "schema": media.get("schema", {}),
            "resolved_schema": resolver.resolve(media.get("schema", {})),
            "examples": media.get("examples", media.get("example")),
            "encoding": media.get("encoding", {}),
        }
        for content_type, media in (body.get("content") or {}).items()
        if isinstance(media, dict)
    }


def _response_contract(op: dict, fmt: str, resolver: _RefResolver) -> dict[str, Any]:
    """Retain status-specific response media types, schemas, and headers."""
    responses = op.get("responses") or {}
    out: dict[str, Any] = {}
    for status, raw in responses.items():
        response = resolver.resolve(raw) if isinstance(raw, dict) and "$ref" in raw else raw
        if not isinstance(response, dict):
            continue
        if fmt == "swagger2":
            schema = response.get("schema", {})
            media_types = op.get("produces") or ["application/json"]
            content = {
                str(media): {"schema": schema, "examples": response.get("examples") or {}}
                for media in media_types
            }
        else:
            content = {
                str(media): {
                    "schema": entry.get("schema", {}),
                    "resolved_schema": resolver.resolve(entry.get("schema", {})),
                    "examples": entry.get("examples", entry.get("example")),
                }
                for media, entry in (response.get("content") or {}).items()
                if isinstance(entry, dict)
            }
        out[str(status)] = {
            "description": response.get("description"),
            "headers": response.get("headers") or {},
            "links": response.get("links") or {},
            "content": content,
        }
    return out


def _response_id_fields(op: dict, fmt: str, resolver: _RefResolver) -> list[str]:
    """Names of id-like fields a 2xx response returns (the identifiers it produces)."""
    found: list[str] = []
    for code, resp in (op.get("responses") or {}).items():
        if not str(code).startswith("2") or not isinstance(resp, dict):
            continue
        resp = resolver.resolve(resp) if "$ref" in resp else resp
        if fmt == "swagger2":
            schemas = [resp.get("schema", {})]
        else:
            schemas = [m.get("schema", {}) for m in (resp.get("content") or {}).values()]
        for schema in schemas:
            _collect_id_fields(schema, resolver, found, depth=0)
    # Stable de-dup.
    seen: set[str] = set()
    return [f for f in found if not (f in seen or seen.add(f))]


def _collect_id_fields(
    schema: Any, resolver: _RefResolver, out: list[str], depth: int
) -> None:
    """Walk a response schema (objects + array items) collecting id-like field names."""
    if depth > _MAX_SCHEMA_DEPTH:
        return
    s = _merge_all_of(schema, resolver)
    if "items" in s or s.get("type") == "array":
        _collect_id_fields(s.get("items", {}), resolver, out, depth + 1)
        return
    for name, prop in (s.get("properties") or {}).items():
        if is_id_like(name) and name not in out:
            out.append(name)
        rp = resolver.resolve(prop) if isinstance(prop, dict) else {}
        if rp.get("type") in ("object", "array") or "items" in rp or "properties" in rp:
            _collect_id_fields(rp, resolver, out, depth + 1)
