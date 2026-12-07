"""Parse a GraphQL schema (introspection JSON or SDL) into typed operations.

GraphQL has no per-object URL — everything is ``POST /graphql`` — so the testable
unit is the root **operation** (a ``query``/``mutation`` field). This module lifts
each one with its typed arguments, flags id-taking args (the BOLA/IDOR surface),
resolves the return type's id fields (for producer→consumer linking), and builds a
minimal ready-to-POST document with a sample id substituted.

Two input shapes are supported: the standard introspection result
(``{"data": {"__schema": ...}}`` — exactly what ``graphql_scan`` fetches) and SDL
text (``type Query { ... }``), parsed best-effort without a GraphQL dependency.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from ..access_control.heuristics import is_id_like
from .models import GraphQLArg, GraphQLOperation, ProducerConsumerLink

_SCALAR_NAMES = {"ID", "String", "Int", "Float", "Boolean"}
_SAMPLE_ID = "1"


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #


def detect_graphql(doc: Any) -> Optional[str]:
    """Return ``"introspection"`` / ``"sdl"`` / ``None`` for a candidate document."""
    if isinstance(doc, dict):
        schema = _schema_root(doc)
        if isinstance(schema, dict) and "types" in schema:
            return "introspection"
        return None
    if isinstance(doc, str) and re.search(r"\btype\s+(?:Query|Mutation|\w+)\s*\{", doc):
        return "sdl"
    return None


def _schema_root(doc: dict) -> Any:
    """Find the ``__schema`` object whether wrapped in ``data`` or not."""
    if "__schema" in doc:
        return doc["__schema"]
    data = doc.get("data")
    if isinstance(data, dict):
        return data.get("__schema")
    return None


# --------------------------------------------------------------------------- #
# Introspection JSON
# --------------------------------------------------------------------------- #


def _render_type(t: Optional[dict]) -> str:
    """Render an introspection type ref, e.g. ``{NON_NULL,[ID]}`` → ``"[ID]!"``... """
    if not t:
        return "?"
    kind = t.get("kind")
    if kind == "NON_NULL":
        return _render_type(t.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + _render_type(t.get("ofType")) + "]"
    return t.get("name") or "?"


def _named_type(t: Optional[dict]) -> Optional[str]:
    """Unwrap NON_NULL/LIST to the underlying named type."""
    while t and t.get("ofType"):
        t = t["ofType"]
    return t.get("name") if t else None


def parse_introspection(doc: dict) -> list[GraphQLOperation]:
    """Lift query+mutation root fields from an introspection result."""
    schema = _schema_root(doc) or {}
    types = {t.get("name"): t for t in schema.get("types", []) if isinstance(t, dict)}
    ops: list[GraphQLOperation] = []
    for kind, root_key in (("query", "queryType"), ("mutation", "mutationType")):
        root_name = (schema.get(root_key) or {}).get("name")
        root = types.get(root_name)
        if not root:
            continue
        for field in root.get("fields") or []:
            ops.append(_op_from_introspection(kind, field, types))
    return ops


def _op_from_introspection(kind: str, field: dict, types: dict) -> GraphQLOperation:
    args: list[GraphQLArg] = []
    for a in field.get("args") or []:
        rendered = _render_type(a.get("type"))
        named = _named_type(a.get("type"))
        nested_fields, enum_values = _type_details(named, types, set(), 0)
        type_obj = types.get(named) or {}
        args.append(GraphQLArg(
            name=a["name"], type=rendered, required=rendered.endswith("!"),
            id_like=is_id_like(a["name"]) or named == "ID",
            input_fields=nested_fields, enum_values=enum_values,
            type_kind=str(type_obj.get("kind") or "unknown").lower(),
        ))
    ret_named = _named_type(field.get("type"))
    ret_obj = types.get(ret_named)
    returns = [
        f["name"] for f in (ret_obj or {}).get("fields") or [] if is_id_like(f["name"])
    ]
    return GraphQLOperation(
        name=field["name"], kind=kind, args=args,
        return_type=ret_named or "", returns_id_fields=returns,
        document=_build_document(kind, field["name"], args, ret_obj, types),
    )


def _type_details(name: str | None, types: dict, seen: set[str], depth: int):
    """Return bounded nested input fields or enum values for a type reference."""
    if not name or depth >= 8 or name in seen:
        return [], []
    item = types.get(name) or {}
    if item.get("kind") == "ENUM":
        return [], [str(row["name"]) for row in item.get("enumValues") or []
                    if isinstance(row, dict) and row.get("name")]
    if item.get("kind") != "INPUT_OBJECT":
        return [], []
    fields = []
    for field in item.get("inputFields") or []:
        if not isinstance(field, dict) or not field.get("name"):
            continue
        rendered = _render_type(field.get("type"))
        named = _named_type(field.get("type"))
        children, values = _type_details(named, types, seen | {name}, depth + 1)
        child_type = types.get(named) or {}
        fields.append(GraphQLArg(
            name=str(field["name"]), type=rendered, required=rendered.endswith("!"),
            id_like=is_id_like(str(field["name"])) or named == "ID",
            input_fields=children, enum_values=values,
            type_kind=str(child_type.get("kind") or "unknown").lower(),
        ))
    return fields, []


def _scalar_selection(ret_obj: Optional[dict], types: dict) -> str:
    """A selection set of the return type's scalar/enum fields (or ``__typename``)."""
    if not ret_obj or not ret_obj.get("fields"):
        return ""
    scalars: list[str] = []
    for f in ret_obj["fields"]:
        if f.get("args"):  # skip fields that themselves need args
            continue
        named = _named_type(f.get("type"))
        to = types.get(named)
        if named in _SCALAR_NAMES or (to and to.get("kind") in ("SCALAR", "ENUM")):
            scalars.append(f["name"])
    picked = scalars[:6] or ["__typename"]
    return "{ " + " ".join(picked) + " }"


def _arg_literal(arg: GraphQLArg) -> str:
    """A sample value literal for an argument, typed by its base scalar."""
    base = arg.type.strip("[]!")
    return _SAMPLE_ID if base in ("Int", "Float") else f'"{_SAMPLE_ID}"'


def _build_document(
    kind: str, name: str, args: list[GraphQLArg], ret_obj: Optional[dict], types: dict
) -> str:
    """A minimal ``query``/``mutation`` doc with required + id-like args filled in."""
    included = [a for a in args if a.required or a.id_like]
    arg_str = ", ".join(f"{a.name}: {_arg_literal(a)}" for a in included)
    call = f"{name}({arg_str})" if arg_str else name
    selection = _scalar_selection(ret_obj, types)
    body = f"{call} {selection}".strip()
    return f"{kind} {{ {body} }}"


# --------------------------------------------------------------------------- #
# SDL (best-effort, dependency-free)
# --------------------------------------------------------------------------- #

def parse_sdl(text: str) -> list[GraphQLOperation]:
    """Best-effort SDL parse of the Query/Mutation root types' fields."""
    blocks = _sdl_blocks(text)
    input_fields = {name: _sdl_fields(body)
                    for name, body in _sdl_blocks(text, keyword="input").items()}
    enums = {name: re.findall(r"[_A-Za-z][_0-9A-Za-z]*", re.sub(r"#[^\n]*", "", body))
             for name, body in _sdl_blocks(text, keyword="enum").items()}
    object_fields = {
        name: _scalar_field_names(body)
        for name, body in blocks.items()
        if name not in ("Query", "Mutation")
    }
    ops: list[GraphQLOperation] = []
    for root, kind in (("Query", "query"), ("Mutation", "mutation")):
        body = blocks.get(root)
        if not body:
            continue
        for fname, raw_args, ret in _iter_fields(body):
            args = [
                _sdl_arg(an, at, input_fields, enums, set(), 0)
                for an, at in _split_args(raw_args or "")
            ]
            ret_named = ret.strip("[]!")
            returns = [f for f in object_fields.get(ret_named, []) if is_id_like(f)]
            ops.append(GraphQLOperation(
                name=fname, kind=kind, args=args, return_type=ret_named,
                returns_id_fields=returns,
                document=_build_sdl_document(kind, fname, args, object_fields.get(ret_named, [])),
            ))
    return ops


def _iter_fields(body: str):
    """Yield complete field signatures from one SDL block."""
    yield from _sdl_fields(body)


def _sdl_blocks(text: str, *, keyword: str = "type") -> dict[str, str]:
    """Extract balanced type/input/enum blocks, including nested input braces."""
    blocks = {}
    pattern = re.compile(r"\b" + re.escape(keyword) + r"\s+([_A-Za-z][_0-9A-Za-z]*)[^\{]*\{")
    for match in pattern.finditer(text):
        depth, pos, start = 1, match.end(), match.end()
        while pos < len(text) and depth:
            if text[pos] == "{": depth += 1
            elif text[pos] == "}": depth -= 1
            pos += 1
        if depth == 0:
            blocks[match.group(1)] = text[start:pos - 1]
    return blocks


def _sdl_fields(body: str) -> list[tuple[str, str, str]]:
    body = re.sub(r"#[^\n]*", "", body)
    chunks, start, parens, brackets = [], 0, 0, 0
    for index, char in enumerate(body):
        if char == "(": parens += 1
        elif char == ")": parens = max(0, parens - 1)
        elif char == "[": brackets += 1
        elif char == "]": brackets = max(0, brackets - 1)
        elif char in "\n," and parens == 0 and brackets == 0:
            if body[start:index].strip(): chunks.append(body[start:index].strip())
            start = index + 1
    if body[start:].strip(): chunks.append(body[start:].strip())
    out = []
    for chunk in chunks:
        match = re.match(r"^([_A-Za-z][_0-9A-Za-z]*)\s*(?:\((.*)\))?\s*:\s*([\[\]!_A-Za-z0-9]+)", chunk, re.DOTALL)
        if match:
            out.append((match.group(1), match.group(2) or "", match.group(3)))
    return out


def _split_args(raw: str) -> list[tuple[str, str]]:
    raw = re.sub(r"#[^\n]*", "", raw)
    pieces, current, depth = [], [], 0
    for char in raw + ",":
        if char in "([{": depth += 1
        elif char in ")]}": depth = max(0, depth - 1)
        if char in ",\n" and depth == 0:
            piece = "".join(current).strip()
            match = re.match(r"^([_A-Za-z][_0-9A-Za-z]*)\s*:\s*([\[\]!_A-Za-z0-9]+)", piece)
            if match: pieces.append((match.group(1), match.group(2)))
            current = []
        else: current.append(char)
    return pieces


def _sdl_arg(name: str, rendered: str, input_fields: dict, enums: dict,
             seen: set[str], depth: int) -> GraphQLArg:
    base = rendered.strip("[]!")
    children = []
    if base in input_fields and base not in seen and depth < 8:
        children = [_sdl_arg(n, typ, input_fields, enums, seen | {base}, depth + 1)
                    for n, _args, typ in input_fields[base]]
    return GraphQLArg(
        name=name, type=rendered, required=rendered.endswith("!"),
        id_like=is_id_like(name) or base == "ID", input_fields=children,
        enum_values=enums.get(base, []),
        type_kind="input_object" if base in input_fields else "enum" if base in enums else "unknown",
    )


def _scalar_field_names(body: str) -> list[str]:
    """Field names of an object type (used to build selection sets / id links)."""
    return [name for name, _args, _ret in _iter_fields(body)]


def _build_sdl_document(
    kind: str, name: str, args: list[GraphQLArg], ret_fields: list[str]
) -> str:
    included = [a for a in args if a.required or a.id_like]
    arg_str = ", ".join(f"{a.name}: {_arg_literal(a)}" for a in included)
    call = f"{name}({arg_str})" if arg_str else name
    selection = "{ " + " ".join(ret_fields[:6]) + " }" if ret_fields else ""
    body = f"{call} {selection}".strip()
    return f"{kind} {{ {body} }}"


# --------------------------------------------------------------------------- #
# Producer / consumer links
# --------------------------------------------------------------------------- #


def build_graphql_links(ops: list[GraphQLOperation]) -> list[ProducerConsumerLink]:
    """Link an operation that *returns* an id to one that *takes* a matching id arg.

    Two keys per producer bridge GraphQL's naming gap (the arg is ``orderId`` but
    the object's field is plain ``id``): the produced field names, and the return
    *type* name + ``id`` (``Order`` → ``orderid``, matching a consumer's ``orderId``).
    """
    from .models import ParamLoc

    producers: dict[str, list[GraphQLOperation]] = {}
    for op in ops:
        if not op.returns_id_fields:
            continue
        keys = {_norm(field) for field in op.returns_id_fields}
        if op.return_type:
            keys.add(_norm(op.return_type) + "id")
        for key in keys:
            producers.setdefault(key, []).append(op)

    links: list[ProducerConsumerLink] = []
    seen: set[tuple[str, str, str]] = set()
    for op in ops:
        for arg in op.args:
            if not arg.id_like:
                continue
            for prod in producers.get(_norm(arg.name), []):
                if prod.name == op.name and prod.kind == op.kind:
                    continue
                cons_sig = f"{op.kind} {op.name}"
                prod_sig = f"{prod.kind} {prod.name}"
                key = (prod_sig, cons_sig, arg.name)
                if key in seen:
                    continue
                seen.add(key)
                links.append(ProducerConsumerLink(
                    identifier=arg.name, producer=prod_sig, consumer=cons_sig,
                    via=ParamLoc.BODY, param=arg.name, reason="graphql field-name match",
                ))
    return links


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


# --------------------------------------------------------------------------- #
# Replay helpers (used by the GraphQL BOLA engine)
# --------------------------------------------------------------------------- #


def substitute_arg(document: str, arg_name: str, value: str, *, numeric: bool = False) -> str:
    """Return ``document`` with ``arg_name``'s value replaced by ``value``.

    Replaces the first ``arg_name: <literal>`` occurrence — turning a sample-id
    document into one that targets a *real* object id captured from another
    principal. ``value`` is JSON-encoded (quoted/escaped) unless ``numeric``.
    """
    literal = str(value) if numeric else json.dumps(str(value))
    pattern = re.compile(rf'(\b{re.escape(arg_name)}\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[\d.]+)')
    return pattern.sub(lambda m: m.group(1) + literal, document, count=1)


def collect_id_values(data: Any, field_names: list[str], *, limit: int = 25) -> list[str]:
    """Recursively collect values of id-like fields from a GraphQL ``data`` object.

    Matches the given produced field names (and any id-like key as a fallback), so a
    producer response's object ids can be replayed into a consumer as another user.
    """
    wanted = {_norm(f) for f in field_names}
    out: list[str] = []

    def walk(node: Any) -> None:
        if len(out) >= limit:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (str, int)) and (_norm(k) in wanted or is_id_like(k)):
                    sval = str(v)
                    if sval and sval not in out:
                        out.append(sval)
                else:
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return out[:limit]
