"""Bounded, non-executing semantic extraction of JavaScript request contracts.

This is deliberately a small structural parser, not a JavaScript runtime or a
claim of full ECMAScript grammar support. It tokenizes literals/comments and
balances delimiters, then handles common fetch/Request/axios idioms. Unsupported
expressions stay attached to the result as unresolved evidence.
"""

from __future__ import annotations
import logging

import ast
from bisect import bisect_right
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit


MAX_SOURCE_CHARS = 2_000_000
MAX_TOKENS = 300_000
MAX_CALLS = 20_000
MAX_RESOLVE_DEPTH = 6

_TOKEN_RE = re.compile(
    r"(?P<space>\s+)"
    r"|(?P<linecomment>//[^\n\r]*)"
    r"|(?P<blockcomment>/\*[\s\S]*?\*/)"
    r"|(?P<string>'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")"
    r"|(?P<template>`(?:\\.|[^`\\])*`)"
    r"|(?P<number>(?:0[xX][\da-fA-F]+|\d+(?:\.\d+)?))"
    r"|(?P<ident>[A-Za-z_$][\w$]*)"
    r"|(?P<punct>=>|\.\.\.|\?\.|&&|\|\||\?\?|===|!==|==|!=|<=|>=|\+\+|--|[{}()\[\].,;:?=+*/!<>-])"
)
_SENSITIVE_HEADER_RE = re.compile(r"authorization|cookie|token|api[-_]?key|secret", re.I)
_GRAPHQL_RE = re.compile(
    r"\b(query|mutation|subscription)\s*(?:([A-Za-z_][\w]*)\s*)?(?:\(([^)]*)\))?",
    re.I,
)


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    start: int
    end: int


@dataclass
class Binding:
    name: str
    scope: tuple[int, ...]
    offset: int
    expr: tuple[int, int] | None
    kind: str
    identity: str = ""


class SemanticJs:
    def __init__(self, source: str, location: str = "", *,
                 max_source_chars: int = MAX_SOURCE_CHARS,
                 max_calls: int = MAX_CALLS) -> None:
        self.source = source
        self.location = location
        self.max_source_chars = max_source_chars
        self.max_calls = max_calls
        self.line_starts = [0]
        self.line_starts.extend(index + 1 for index, char in enumerate(source) if char == "\n")
        self.tokens: list[Token] = []
        self.calls_truncated = False
        self.pairs: dict[int, int] = {}
        self.scopes: list[tuple[int, ...]] = []
        self.bindings: list[Binding] = []
        self.imported_axios: set[str] = set()
        self.imported_fetch: set[str] = set()
        self.malformed_reason: str | None = None
        self._tokenize()
        if self.malformed_reason is None:
            self._structure()
            self._bindings()
            self._imports()

    def _tokenize(self) -> None:
        if len(self.source) > self.max_source_chars:
            self.malformed_reason = "source_size_limit"
            return
        pos = 0
        while pos < len(self.source):
            match = _TOKEN_RE.match(self.source, pos)
            if not match:
                # Regex literals and uncommon operators are retained as opaque
                # punctuation. Template/string contents remain single tokens.
                if self.source[pos] == "/" and self._regex_can_start():
                    end = self._regex_end(pos)
                    if end is None:
                        self.malformed_reason = "unterminated_regex_literal"
                        return
                    self.tokens.append(Token("regex", self.source[pos:end], pos, end))
                    pos = end
                    continue
                if self.source[pos] in "'\"`":
                    self.malformed_reason = "unterminated_string_or_template"
                    return
                self.tokens.append(Token("punct", self.source[pos], pos, pos + 1))
                pos += 1
                continue
            kind = match.lastgroup or "punct"
            value = match.group()
            end = match.end()
            if kind == "blockcomment" and not value.endswith("*/"):
                self.malformed_reason = "unterminated_comment"
                return
            if kind not in {"space", "linecomment", "blockcomment"}:
                self.tokens.append(Token(kind, value, pos, end))
                if len(self.tokens) > MAX_TOKENS:
                    self.malformed_reason = "token_limit"
                    return
            pos = end

    def _regex_can_start(self) -> bool:
        if not self.tokens:
            return True
        previous = self.tokens[-1]
        return previous.value in {"=", "(", "[", "{", ":", ",", "return", "=>", "!", "?"}

    def _regex_end(self, start: int) -> int | None:
        escaped = False
        in_class = False
        for pos in range(start + 1, min(len(self.source), start + 20_000)):
            char = self.source[pos]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == "[":
                in_class = True
            elif char == "]":
                in_class = False
            elif char == "/" and not in_class:
                pos += 1
                while pos < len(self.source) and self.source[pos].isalpha():
                    pos += 1
                return pos
            elif char in "\r\n":
                return None
        return None

    def _structure(self) -> None:
        stack: list[int] = []
        scope_stack: list[int] = []
        next_scope = 1
        opener = {"(": ")", "[": "]", "{": "}"}
        closers = {value: key for key, value in opener.items()}
        for index, token in enumerate(self.tokens):
            self.scopes.append(tuple(scope_stack))
            value = token.value
            if value in opener:
                stack.append(index)
                if value == "{":
                    scope_stack.append(next_scope)
                    next_scope += 1
            elif value in closers:
                if not stack or self.tokens[stack[-1]].value != closers[value]:
                    self.malformed_reason = "unbalanced_delimiters"
                    return
                start = stack.pop()
                self.pairs[start] = index
                self.pairs[index] = start
                if value == "}" and scope_stack:
                    scope_stack.pop()
        if stack:
            self.malformed_reason = "unbalanced_delimiters"

    def _bindings(self) -> None:
        ts = self.tokens
        for i, token in enumerate(ts[:-1]):
            if token.value not in {"const", "let", "var"} or ts[i + 1].kind != "ident":
                continue
            name_i = i + 1
            name = ts[name_i].value
            scope = self.scopes[i]
            expr = None
            if name_i + 1 < len(ts) and ts[name_i + 1].value == "=":
                begin = name_i + 2
                end = self._expression_end(begin)
                if end > begin:
                    expr = (begin, end)
            binding = Binding(name, scope, token.start, expr, token.value)
            binding.identity = f"{self.location}#{'.'.join(map(str, scope))}:{name}@{token.start}"
            self.bindings.append(binding)

    def _expression_end(self, start: int) -> int:
        i = start
        while i < len(self.tokens):
            value = self.tokens[i].value
            if value in {"(", "[", "{"} and i in self.pairs:
                i = self.pairs[i] + 1
                continue
            if value in {",", ";", "}"}:
                break
            i += 1
        return i

    def _imports(self) -> None:
        ts = self.tokens
        for i, token in enumerate(ts):
            if token.value == "import":
                end = min(len(ts), i + 24)
                module = next((t.value[1:-1] for t in ts[i + 1:end]
                               if t.kind == "string"), None)
                if not module:
                    continue
                aliases = [t.value for t in ts[i + 1:end]
                           if t.kind == "ident" and t.value not in {"from", "as"}]
                if module == "axios":
                    self.imported_axios.update(aliases[:2])
                if module in {"whatwg-fetch", "node-fetch"}:
                    self.imported_fetch.update(aliases[:2])
            if token.value == "require" and i + 3 < len(ts):
                if ts[i + 1].value == "(" and ts[i + 2].kind == "string":
                    module = ts[i + 2].value[1:-1]
                    if module == "axios" and i >= 1 and ts[i - 1].value == "=":
                        if i >= 2 and ts[i - 2].kind == "ident":
                            self.imported_axios.add(ts[i - 2].value)

    def scope_at(self, token_index: int) -> tuple[int, ...]:
        return self.scopes[token_index] if token_index < len(self.scopes) else ()

    def binding(self, name: str, token_index: int) -> Binding | None:
        current_scope = self.scope_at(token_index)
        choices = [row for row in self.bindings if row.name == name and row.offset <= self.tokens[token_index].start
                   and current_scope[:len(row.scope)] == row.scope]
        return max(choices, key=lambda row: (len(row.scope), row.offset), default=None)

    def expression(self, start: int, end: int) -> str:
        if start >= end:
            return ""
        return self.source[self.tokens[start].start:self.tokens[end - 1].end]

    def span(self, start: int, end: int) -> dict[str, int]:
        a = self.tokens[start].start
        b = self.tokens[end - 1].end if end > start else a
        line_index = bisect_right(self.line_starts, a) - 1
        return {"start": a, "end": b, "line": line_index + 1,
                "column": a - self.line_starts[line_index]}

    def split_args(self, opening: int) -> list[tuple[int, int]]:
        closing = self.pairs.get(opening)
        if closing is None:
            return []
        parts = []
        start = opening + 1
        i = start
        while i < closing:
            if self.tokens[i].value in {"(", "[", "{"} and i in self.pairs:
                i = self.pairs[i]
            elif self.tokens[i].value == ",":
                parts.append((start, i))
                start = i + 1
            i += 1
        if start < closing:
            parts.append((start, closing))
        return parts

    def _string(self, token: Token) -> str | None:
        if token.kind != "string":
            return None
        try:
            return ast.literal_eval(token.value)
        except (SyntaxError, ValueError):
            inner = token.value[1:-1]
            return re.sub(r"\\([\\'\"nrt])", lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(1), m.group(1)), inner)

    def _simple_value(self, start: int, end: int, at: int, depth: int = 0):
        if depth > MAX_RESOLVE_DEPTH or start >= end:
            return None, self.expression(start, end) or "empty_expression"
        ts = self.tokens
        if end - start == 1:
            token = ts[start]
            literal = self._string(token)
            if literal is not None:
                return literal, None
            if token.kind == "template":
                return self._template(token, at), None
            if token.value in {"true", "false", "null"}:
                return {"true": True, "false": False, "null": None}[token.value], None
            if token.kind == "number":
                try:
                    return (float(token.value) if "." in token.value else int(token.value, 0)), None
                except ValueError:
                    logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            if token.kind == "ident":
                row = self.binding(token.value, at)
                if row and row.expr:
                    value, unresolved = self._simple_value(*row.expr, at=at, depth=depth + 1)
                    if isinstance(value, dict) and value.get("$form_type") == "multipart":
                        fields, field_unknown = self._form_fields(token.value, at)
                        value = {**value, "fields": fields}
                        unresolved = "; ".join(filter(None, (unresolved, field_unknown))) or None
                    return value, unresolved
                return None, token.value
        if ts[start].value == "{" and self.pairs.get(start) == end - 1:
            return self._object(start, end, at, depth + 1)
        if ts[start].value == "[" and self.pairs.get(start) == end - 1:
            items = []
            for left, right in self.split_args(start):
                value, _unknown = self._simple_value(left, right, at, depth + 1)
                items.append(value)
            return items, None
        plus_parts = []
        part_start = start
        i = start
        while i < end:
            if ts[i].value in {"(", "[", "{"} and i in self.pairs:
                i = self.pairs[i]
            elif ts[i].value == "+":
                plus_parts.append((part_start, i))
                part_start = i + 1
            i += 1
        if plus_parts:
            plus_parts.append((part_start, end))
            chunks = []
            unresolved = []
            for left, right in plus_parts:
                value, unknown = self._simple_value(left, right, at, depth + 1)
                if isinstance(value, str):
                    chunks.append(value)
                elif right == left + 1 and ts[left].kind == "ident":
                    name = ts[left].value
                    chunks.append("{" + name + "}")
                    unresolved.append(name)
                else:
                    return None, self.expression(left, right)
                if unknown:
                    unresolved.append(unknown)
            return "".join(chunks), "; ".join(sorted(set(unresolved))) or None
        if ts[start].value == "new" and start + 1 < end:
            ctor = ts[start + 1].value
            if ctor in {"URLSearchParams", "URL", "FormData", "Request"}:
                args = self.split_args(start + 2) if start + 2 < end and ts[start + 2].value == "(" else []
                arg_value = self._simple_value(*args[0], at=at, depth=depth + 1)[0] if args else None
                if ctor == "FormData":
                    return {"$form_type": "multipart", "fields": {}}, None
                if ctor == "URLSearchParams" and isinstance(arg_value, dict):
                    return {"$form_type": "form", "fields": {str(k): str(v) for k, v in arg_value.items()}}, None
                if ctor == "URLSearchParams" and isinstance(arg_value, str):
                    return {"$form_type": "form", "fields": dict(parse_qsl(arg_value, keep_blank_values=True))}, None
                if ctor == "URLSearchParams" and isinstance(arg_value, list):
                    try:
                        return {"$form_type": "form", "fields": dict(arg_value)}, None
                    except (TypeError, ValueError):
                        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                if ctor == "URL" and isinstance(arg_value, str):
                    base_value = self._simple_value(*args[1], at=at, depth=depth + 1)[0] if len(args) > 1 else None
                    return urljoin(str(base_value or ""), arg_value), None
                if ctor == "Request" and isinstance(arg_value, str):
                    options_value = self._simple_value(*args[1], at=at, depth=depth + 1)[0] if len(args) > 1 else {}
                    return {"$request_url": arg_value,
                            "$request_options": options_value if isinstance(options_value, dict) else {}}, None
        if (ts[start].value == "JSON" and start + 3 < end
                and ts[start + 1].value == "." and ts[start + 2].value == "stringify"
                and ts[start + 3].value == "(" and start + 3 in self.pairs):
            args = self.split_args(start + 3)
            if args:
                value, unknown = self._simple_value(*args[0], at=at, depth=depth + 1)
                return value, unknown
        expr = self.expression(start, end)
        return None, expr

    def _template(self, token: Token, at: int) -> str:
        value = token.value[1:-1]
        def substitute(match):
            expression = match.group(1).strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", expression):
                resolved, _ = self._simple_value(
                    self._find_ident(expression, at), self._find_ident(expression, at) + 1,
                    at=at, depth=1,
                ) if self._find_ident(expression, at) is not None else (None, expression)
                if isinstance(resolved, str):
                    return resolved
                return "{" + expression + "}"
            return "{" + expression + "}"
        return re.sub(r"\$\{([^}]+)\}", substitute, value)

    def _find_ident(self, name: str, at: int) -> int | None:
        row = self.binding(name, at)
        if row:
            # The stored raw expression can be resolved directly by callers;
            # this helper only handles a literal declaration RHS.
            return row.expr[0] if row.expr and row.expr[1] == row.expr[0] + 1 else None
        return None

    def _object(self, start: int, end: int, at: int, depth: int) -> tuple[dict, str | None]:
        values: dict[str, Any] = {}
        unresolved = []
        for left, right in self.split_args(start):
            if left >= right:
                continue
            if self.tokens[left].value == "...":
                unresolved.append(self.expression(left, right))
                continue
            colon = next((i for i in range(left, right) if self.tokens[i].value == ":"), None)
            if colon is None or colon != left + 1:
                # Shorthand {body} is a value reference, not a proven shape.
                unresolved.append(self.expression(left, right))
                continue
            key_token = self.tokens[left]
            key = self._string(key_token) if key_token.kind == "string" else key_token.value
            if key is None:
                unresolved.append(self.expression(left, right))
                continue
            value, unknown = self._simple_value(colon + 1, right, at, depth)
            values[str(key)] = value
            if unknown:
                unresolved.append(f"{key}={unknown}")
        return values, "; ".join(unresolved) if unresolved else None

    def _form_fields(self, name: str, at: int) -> tuple[dict, str | None]:
        """Recover nearby FormData.append/set fields for the same lexical binding."""
        use_binding = self.binding(name, at)
        fields = {}
        unresolved = []
        begin = next((index for index, token in enumerate(self.tokens)
                      if token.start >= (use_binding.offset if use_binding else 0)), 0)
        for index in range(begin, min(at, len(self.tokens) - 3)):
            if (self.tokens[index].value != name or index + 3 >= len(self.tokens)
                    or self.tokens[index + 1].value != "."
                    or self.tokens[index + 2].value not in {"append", "set"}
                    or self.tokens[index + 3].value != "("):
                continue
            if self.binding(name, index) != use_binding:
                continue
            args = self.split_args(index + 3)
            if len(args) < 2:
                continue
            key, key_unknown = self._value_at(args[0], index + 3)
            value, value_unknown = self._value_at(args[1], index + 3)
            if isinstance(key, str):
                fields[key] = value
            else:
                unresolved.append(f"FormData.append:{key_unknown or self.expression(*args[0])}")
            if value_unknown:
                unresolved.append(f"FormData[{key or '?'}]:{value_unknown}")
        return fields, "; ".join(unresolved) if unresolved else None

    def _callee(self, opening: int) -> tuple[int, int, str] | None:
        end = opening
        if end <= 0 or self.tokens[end - 1].kind != "ident":
            return None
        start = end - 1
        while start >= 2 and self.tokens[start - 1].value in {".", "?."} and self.tokens[start - 2].kind == "ident":
            start -= 2
        callee = self.expression(start, end)
        return start, end, callee

    def _axios_identity(self, root: str, token_index: int) -> tuple[str, str | None] | None:
        binding = self.binding(root, token_index)
        if binding:
            if binding.expr:
                expr = self.expression(*binding.expr)
                if re.fullmatch(r"(?:[\w$]+\.)?create\s*\(.*\)", expr, re.S):
                    base = None
                    m = re.search(r"\bbaseURL\s*:\s*(['\"])(.*?)\1", expr, re.S)
                    if m:
                        base = m.group(2)
                    return binding.identity, base
                if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
                    return self._axios_identity(expr, token_index)
            return None
        if root == "axios" or root in self.imported_axios:
            return f"{self.location}#axios:{root}", None
        return None

    def _request_calls(self):
        calls = []
        ts = self.tokens
        for opening, token in enumerate(ts):
            if token.value != "(" or opening not in self.pairs:
                continue
            callee_info = self._callee(opening)
            if not callee_info:
                continue
            start, _, callee = callee_info
            parts = self.split_args(opening)
            if len(calls) >= self.max_calls:
                self.calls_truncated = True
                break
            root = callee.split(".", 1)[0]
            last = callee.rsplit(".", 1)[-1]
            explicit_new = start > 0 and ts[start - 1].value == "new"
            family = None
            client_id = None
            base_url = None
            method = None
            if (root == "fetch" or root in self.imported_fetch) and callee == root:
                family, method = "fetch", "GET"
            elif explicit_new and callee == "Request":
                family, method = "request", "GET"
            elif root == "axios" or root in self.imported_axios or self.binding(root, start):
                identity = self._axios_identity(root, start)
                if identity and (callee == root or last in {"get", "post", "put", "patch", "delete", "request"}):
                    family, client_id, base_url = "axios", identity[0], identity[1]
                    if last in {"get", "post", "put", "patch", "delete"}:
                        method = last.upper()
            if not family:
                continue
            calls.append({"opening": opening, "start": start, "parts": parts, "callee": callee,
                          "family": family, "method": method, "client_id": client_id,
                          "base_url": base_url, "explicit_new": explicit_new})
        return self._expand_simple_wrappers(calls)

    def _functions(self):
        """Find named declarations and arrow functions usable as one-hop wrappers."""
        functions = []
        ts = self.tokens
        for index, token in enumerate(ts):
            if token.value != "function" or index + 3 >= len(ts):
                continue
            name_index = index + 1
            if ts[name_index].kind != "ident" or ts[index + 2].value != "(":
                continue
            params_open = index + 2
            params_close = self.pairs.get(params_open)
            if params_close is None or params_close + 1 >= len(ts) or ts[params_close + 1].value != "{":
                continue
            body_open = params_close + 1
            body_close = self.pairs.get(body_open)
            if body_close is None:
                continue
            params = []
            for left, right in self.split_args(params_open):
                if right == left + 1 and ts[left].kind == "ident":
                    params.append(ts[left].value)
            functions.append({
                "name": ts[name_index].value, "scope": self.scope_at(name_index),
                "params": params, "body_start": body_open + 1,
                "body_end": body_close, "definition_start": index,
            })
        for binding in self.bindings:
            if not binding.expr:
                continue
            start, end = binding.expr
            arrow = next((i for i in range(start, end) if ts[i].value == "=>"), None)
            if arrow is None:
                continue
            if arrow > start and ts[arrow - 1].value == ")" and arrow - 1 in self.pairs:
                params_open = self.pairs[arrow - 1]
                raw_params = self.split_args(params_open)
                params = [ts[left].value for left, right in raw_params
                          if right == left + 1 and ts[left].kind == "ident"]
            elif arrow == start + 1 and ts[start].kind == "ident":
                params = [ts[start].value]
            else:
                continue
            body_start = arrow + 1
            body_end = end
            if body_start < end and ts[body_start].value == "{" and body_start in self.pairs:
                body_end = self.pairs[body_start]
            functions.append({
                "name": binding.name, "scope": binding.scope, "params": params,
                "body_start": body_start, "body_end": body_end,
                "definition_start": start,
            })
        return functions

    def _expand_simple_wrappers(self, calls):
        functions = self._functions()
        expanded = []
        wrapped_inner = set()
        for function in functions:
            inner_calls = [call for call in calls
                           if function["body_start"] <= call["start"] < function["body_end"]]
            if not inner_calls:
                continue
            for opening, token in enumerate(self.tokens):
                if (token.value != "(" or opening not in self.pairs or opening == 0
                        or self.tokens[opening - 1].value != function["name"]):
                    continue
                call_start = opening - 1
                if call_start > 0 and self.tokens[call_start - 1].value == "function":
                    continue
                if function["body_start"] <= call_start < function["body_end"]:
                    continue
                if self.scope_at(call_start)[:len(function["scope"])] != function["scope"]:
                    continue
                actuals = self.split_args(opening)
                mapping = {param: actuals[idx] for idx, param in enumerate(function["params"])
                           if idx < len(actuals)}
                for inner in inner_calls:
                    clone = dict(inner)
                    clone["bound_args"] = mapping
                    clone["callsite_start"] = call_start
                    clone["callsite_opening"] = opening
                    expanded.append(clone)
                    wrapped_inner.add((inner["opening"], inner["callee"]))
        expanded.extend(call for call in calls
                        if (call["opening"], call["callee"]) not in wrapped_inner)
        return expanded

    def _value_at(self, part, at):
        if part is None:
            return None, None
        return self._simple_value(*part, at=at)

    def _call_value_at(self, call, part, at):
        if part is None:
            return None, None
        bound = call.get("bound_args") or {}
        if part[1] == part[0] + 1 and self.tokens[part[0]].kind == "ident":
            actual = bound.get(self.tokens[part[0]].value)
            if actual:
                return self._value_at(actual, call.get("callsite_opening", at))
        return self._value_at(part, at)

    def contracts(self) -> tuple[list[dict], list[dict], str | None]:
        if self.malformed_reason:
            return [], [], self.malformed_reason
        methods = []
        graphql = self.graphql_operations()
        calls = self._request_calls()
        for call in calls:
            parts = call["parts"]
            start = call["start"]
            at = call["opening"]
            family = call["family"]
            http_method = call["method"]
            endpoint = None
            options = None
            data_arg = None
            if family in {"fetch", "request"}:
                endpoint, endpoint_unknown = self._call_value_at(call, parts[0], at) if parts else (None, None)
                if len(parts) > 1:
                    options = self._call_value_at(call, parts[1], at)
            elif family == "axios":
                last = call["callee"].rsplit(".", 1)[-1]
                if last in {"get", "post", "put", "patch", "delete"}:
                    endpoint, endpoint_unknown = self._call_value_at(call, parts[0], at) if parts else (None, None)
                    data_arg = parts[1] if len(parts) > 1 else None
                    config_arg = parts[2] if len(parts) > 2 else (parts[1] if last == "get" and len(parts) > 1 else None)
                    options = self._call_value_at(call, config_arg, at) if config_arg else ({}, None)
                else:
                    config_arg = parts[0] if parts else None
                    config, config_unknown = self._value_at(config_arg, at)
                    if isinstance(config, dict):
                        endpoint = config.get("url")
                        endpoint_unknown = None if endpoint else "config.url"
                        method = config.get("method")
                        if isinstance(method, str):
                            http_method = method.upper()
                        elif "method" in config:
                            http_method = "UNKNOWN"
                        options = (config, config_unknown)
                    else:
                        endpoint, endpoint_unknown = self._call_value_at(call, parts[0], at) if parts else (None, None)
                        options = self._call_value_at(call, parts[1], at) if len(parts) > 1 else ({}, None)
            if isinstance(endpoint, dict):
                if "$request_url" in endpoint:
                    embedded_request_options = endpoint.get("$request_options", {})
                    endpoint = endpoint.get("$request_url")
                else:
                    embedded_request_options = {}
                    endpoint = endpoint.get("url")
            else:
                embedded_request_options = {}
            unresolved = []
            if not isinstance(endpoint, str) or not endpoint.strip():
                expression = self.expression(*(parts[0] if parts else (start, start)))
                unresolved.append(f"url:{endpoint_unknown or expression or 'unresolved'}")
                span_start = call.get("callsite_start", start)
                span_end = self.pairs.get(call.get("callsite_opening", call["opening"]), call["opening"]) + 1
                methods.append({
                    "name": f"{call['callee']}:unresolved", "endpoint": "",
                    "http_method": http_method or "UNKNOWN", "arguments": {},
                    "content_type": "unknown", "auth_mechanism": None,
                    "location": self.location,
                    "client_id": call["client_id"] or f"{self.location}#fetch",
                    "base_url": call["base_url"],
                    "source_span": self.span(span_start, span_end),
                    "confidence": "low", "unresolved_expressions": sorted(set(unresolved)),
                    "request_headers": {}, "query_parameters": [], "body_fields": {},
                    "operation_type": None, "graphql_document": None,
                })
                continue

            options_value, options_unknown = options if options else ({}, None)
            if endpoint_unknown:
                unresolved.append(f"url:{endpoint_unknown}")
            options_unresolved = not isinstance(options_value, dict)
            if not isinstance(options_value, dict):
                options_value = {}
                if options_unknown:
                    unresolved.append(f"options:{options_unknown}")
            if isinstance(embedded_request_options, dict):
                options_value = {**embedded_request_options, **options_value}
            if family in {"fetch", "request"}:
                configured_method = options_value.get("method")
                if isinstance(configured_method, str):
                    http_method = configured_method.upper()
                elif "method" in options_value:
                    http_method = "UNKNOWN"
                    unresolved.append(f"method:{options_unknown or 'unresolved_expression'}")
                elif options_unresolved:
                    http_method = "UNKNOWN"
                    unresolved.append(f"method:{options_unknown}")
            elif family == "axios" and http_method is None:
                configured_method = options_value.get("method")
                http_method = configured_method.upper() if isinstance(configured_method, str) else (
                    "UNKNOWN" if options_unresolved else "GET")

            url_params = []
            parts_url = urlsplit(endpoint)
            query_pairs = parse_qsl(parts_url.query, keep_blank_values=True)
            for key, value in query_pairs:
                url_params.append({"name": key, "location": "query", "type": "string",
                                   "required": False, "example": value,
                                   "example_source": "client_literal"})
            api_base = call["base_url"]
            if parts_url.scheme and parts_url.netloc:
                api_base = urlunsplit((parts_url.scheme, parts_url.netloc, "", "", ""))
            elif parts_url.netloc:
                api_base = urlunsplit(("https", parts_url.netloc, "", "", ""))
            elif call["base_url"] and not endpoint.startswith("//"):
                # Keep the per-client base separate from the path template. The
                # canonical surface resolver combines them without losing origin.
                api_base = call["base_url"]
            resolved = urlsplit(endpoint)
            path = resolved.path or "/"
            path = re.sub(r"\$\{([A-Za-z_$][\w$]*)\}", r"{\1}", path)
            endpoint = path
            existing_param_names = {row["name"] for row in url_params}
            for name in re.findall(r"\{([^{}]+)\}", path):
                if name not in existing_param_names:
                    url_params.append({"name": name, "location": "path", "type": "unknown",
                                       "required": True, "example": None,
                                       "example_source": "none"})

            headers = {}
            headers_value = options_value.get("headers")
            if isinstance(headers_value, dict):
                for key, value in headers_value.items():
                    headers[str(key)] = "[redacted]" if _SENSITIVE_HEADER_RE.search(str(key)) else value
            auth = next((str(key) for key in headers if _SENSITIVE_HEADER_RE.search(key)), None)
            auth_mechanism = f"header:{auth}" if auth else None
            query_value = options_value.get("params")
            if isinstance(query_value, dict):
                for key, value in query_value.items():
                    url_params.append({"name": str(key), "location": "query", "type": "unknown",
                                       "required": False, "example": value,
                                       "example_source": "client_literal" if value is not None else "none"})

            body_value = None
            body_expr = None
            if family in {"fetch", "request"}:
                body_expr = options_value.get("body")
                if body_expr is None and options_unknown:
                    unresolved.append(f"body:{options_unknown}")
            elif family == "axios":
                if call["callee"].rsplit(".", 1)[-1] in {"get", "post", "put", "patch", "delete"}:
                    if http_method not in {"GET", "HEAD", "OPTIONS"}:
                        body_value, body_unknown = self._call_value_at(call, data_arg, at) if data_arg else (None, None)
                        if body_unknown:
                            unresolved.append(f"body:{body_unknown}")
                else:
                    body_value = options_value.get("data")
            if isinstance(body_expr, (dict, list, str)):
                body_value = body_expr
            if isinstance(body_value, dict) and body_value.get("$form_type"):
                content_type = body_value["$form_type"]
                body_value = body_value.get("fields", {})
            else:
                content_type = None
            if isinstance(body_value, dict):
                body_fields = body_value
                content_type = content_type or "json"
            else:
                body_fields = {}
                content_type = content_type or ("unknown" if body_value is not None else "none")
            type_hint = str(headers.get("Content-Type", headers.get("content-type", ""))).lower()
            if "multipart/form-data" in type_hint or "FormData" in str(body_expr):
                content_type = "multipart"
            elif "application/x-www-form-urlencoded" in type_hint or "URLSearchParams" in str(body_expr):
                content_type = "form"
            elif body_value is not None and content_type == "unknown":
                content_type = "json"
            if options_unknown:
                unresolved.append(f"options:{options_unknown}")

            span_start = call.get("callsite_start", start)
            span_opening = call.get("callsite_opening", call["opening"])
            span = self.span(span_start, self.pairs[span_opening] + 1)
            method_span = span
            client_id = call["client_id"] or f"{self.location}#fetch"
            confidence = "high" if not unresolved else "medium"
            name = f"{call['callee']}:{http_method}:{endpoint}"
            result = {
                "name": name, "endpoint": endpoint, "http_method": http_method or "UNKNOWN",
                "arguments": {**{row["name"]: row.get("example") for row in url_params}, **body_fields},
                "content_type": content_type, "auth_mechanism": auth_mechanism,
                "location": self.location, "client_id": client_id,
                "base_url": api_base,
                "source_span": method_span, "confidence": confidence,
                "unresolved_expressions": sorted(set(unresolved)),
                "request_headers": headers, "query_parameters": url_params,
                "body_fields": body_fields, "operation_type": None,
                "graphql_document": None,
            }
            # Attach GraphQL documents referenced by this GraphQL request call.
            if "graphql" in endpoint.lower():
                docs = [item for item in graphql if abs(item["source_span"]["start"] - span["start"]) < 20_000]
                for operation in docs[:20]:
                    row = dict(result)
                    row.update({"operation_type": operation["operation_type"],
                                "graphql_document": operation["document"],
                                "source_span": operation["source_span"],
                                "confidence": operation["confidence"]})
                    methods.append(row)
            if not any(row["endpoint"] == result["endpoint"] and row["location"] == result["location"]
                       and row["client_id"] == result["client_id"]
                       and row["operation_type"] is not None for row in methods[-20:]):
                methods.append(result)
        # Independent GraphQL documents are still reported as operations, with
        # their evidence, even when endpoint/client linkage is unresolved.
        deduplicated = {}
        for row in methods:
            key = json.dumps({k: row.get(k) for k in (
                "endpoint", "http_method", "client_id", "content_type", "request_headers",
                "query_parameters", "body_fields", "graphql_document",
            )}, sort_keys=True, default=str, separators=(",", ":"))
            rank = {"high": 3, "medium": 2, "low": 1}
            if (key not in deduplicated
                    or rank.get(row["confidence"], 0)
                    > rank.get(deduplicated[key]["confidence"], 0)):
                deduplicated[key] = row
        status = self.malformed_reason or ("call_limit" if self.calls_truncated else None)
        return list(deduplicated.values()), graphql, status

    def graphql_operations(self) -> list[dict]:
        operations = []
        for token_index, token in enumerate(self.tokens):
            content = self._string(token) if token.kind == "string" else (
                token.value[1:-1] if token.kind == "template" and "${" not in token.value else None)
            if not content:
                continue
            match = _GRAPHQL_RE.search(content)
            if not match:
                continue
            operation = match.group(1).lower()
            name = match.group(2)
            variables = re.findall(r"\$([A-Za-z_][\w]*)\s*:\s*([A-Za-z_][\w!\[\]]*)", match.group(3) or "")
            span = self.span(token_index, token_index + 1)
            operations.append({
                "operation_type": operation, "name": name,
                "variables": {key: type_name for key, type_name in variables},
                "document": content, "location": self.location,
                "source_span": span, "evidence_ref": f"js-graphql:{self.location}:{span['start']}",
                "confidence": "high",
            })
        return operations


def extract_semantic_api(source: str, location: str = "", *,
                         max_source_chars: int = MAX_SOURCE_CHARS,
                         max_calls: int = MAX_CALLS) -> tuple[list[dict], list[dict], str | None]:
    """Extract bounded request contracts and GraphQL operations without execution."""
    return SemanticJs(source, location, max_source_chars=max_source_chars,
                      max_calls=max_calls).contracts()
