"""Manual request MCP tools: replay one request, fuzz one request."""

from __future__ import annotations

import logging



from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.manual")

__all__ = [
    'replay_request',
    'fuzz_request',
]


@mcp.tool()
async def replay_request(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    json_body: dict | None = None,
    body: str | None = None,
    mutation: dict | None = None,
    as_role: str | None = None,
    raw: str | None = None,
) -> dict:
    """Repeater: replay one request (optionally as a live role), mutate exactly what
    you want, and diff the result against the baseline. The manual workhorse for
    turning a hypothesis into a one-shot experiment — BOLA/mass-assign/auth-bypass
    probing, header tampering, method switching, verifying a finding.

    Args:
        url/method/headers/json_body/body: the base request (or pass ``raw``).
        raw: a Burp-style raw request paste (request line + headers + blank line + body);
            when set it supersedes the structured fields (Host header → the URL).
        mutation: what to change, any combination of:
            ``{"method": "PUT"}`` — switch HTTP method
            ``{"query": {"id": "2"}}`` — set/replace query params
            ``{"headers": {"X-Role": "admin"}}`` — set request headers
            ``{"json": {"role": "admin", "user.isAdmin": true}}`` — set JSON body keys (dot-path)
            ``{"body": "raw=payload"}`` — replace the whole body
            ``{"replace": {"§id§": "9001"}}`` — string-replace a marker anywhere
            With a mutation the tool sends BOTH baseline and mutated and returns a diff
            (status change / length delta / body similarity / reflected values / error leaks).
        as_role: role name to send as (imported/provisioned); omit for anonymous.

    Returns baseline (+ mutated + diff) response summaries. Read-only unless the
    method/body you supply is itself a write — you are the operator, it does what you say.
    """
    from ...hacktools import HttpRequest, parse_raw_request, replay

    if raw:
        try:
            req = parse_raw_request(raw)
        except ValueError as exc:
            return _err(f"Could not parse raw request: {exc}", reason="bad_raw")
        url = req.url
    else:
        if not url:
            return _err("Provide either 'url' or 'raw'.", reason="no_target")
        req = HttpRequest(method=method.upper(), url=url, headers=headers or {},
                          json_body=json_body, body=body)

    scope_err = _url_in_scope(req.url)
    if scope_err:
        return _err(scope_err, reason="out_of_scope")
    if mutation and mutation.get("url"):
        me = _url_in_scope(str(mutation["url"]))
        if me:
            return _err(f"Mutated URL out of scope: {me}", reason="out_of_scope")

    principal, role_err = _resolve_role(as_role)
    if role_err:
        return _err(role_err, reason="unknown_role")

    try:
        result = await replay(req, role_manager.request_as, principal, mutation)
    except Exception as exc:
        return _err(f"replay failed: {exc}", reason="send_error")
    return {"ok": True, "as_role": as_role or "anonymous", "url": req.url, **result}
@mcp.tool()
async def fuzz_request(
    url: str,
    position: dict,
    payloads: list[str] | None = None,
    payload_set: str | None = None,
    method: str = "GET",
    headers: dict | None = None,
    json_body: dict | None = None,
    body: str | None = None,
    as_role: str | None = None,
    raw: str | None = None,
    max_payloads: int = 100,
) -> dict:
    """Intruder: sweep a wordlist through ONE position in a request and rank the
    anomalies (status change / length delta / reflection / SQL-error / stack-trace /
    SSTI-eval / path leak). The fuzzing half of the repeater — IDOR enumeration,
    param mining, injection probing, auth-header brute of a single field.

    Args:
        url/method/headers/json_body/body/raw: the base request (see replay_request).
        position: the single injection point, one of
            ``{"query": "id"}`` | ``{"header": "X-Forwarded-For"}`` |
            ``{"json": "role"}`` | ``{"replace": "§FUZZ§"}``.
        payloads: explicit wordlist, OR
        payload_set: a builtin set — one of: idor_ints, auth_headers, sqli_probe,
            ssti_probe, traversal, roles, bool_flags.
        as_role: role to send as; omit for anonymous.
        max_payloads: safety cap (default 100).

    Returns baseline + a score-ranked list of interesting hits (empty if the field
    is properly validated). Sends attack payloads — authorized targets only.
    """
    from ...hacktools import BUILTIN_PAYLOADS, HttpRequest, fuzz, parse_raw_request

    if payloads is None and payload_set:
        payloads = BUILTIN_PAYLOADS.get(payload_set)
        if payloads is None:
            return _err(
                f"Unknown payload_set '{payload_set}'. Options: {', '.join(BUILTIN_PAYLOADS)}.",
                reason="bad_payload_set",
            )
    if not payloads:
        return _err("Provide 'payloads' or a 'payload_set'.", reason="no_payloads")
    if not position or not isinstance(position, dict) or len(position) != 1:
        return _err(
            "position must be a single-key dict, e.g. {'query': 'id'} or {'json': 'role'}.",
            reason="bad_position",
        )
    if next(iter(position)) not in ("query", "header", "json", "replace"):
        return _err("position key must be one of: query, header, json, replace.",
                    reason="bad_position")

    if raw:
        try:
            req = parse_raw_request(raw)
        except ValueError as exc:
            return _err(f"Could not parse raw request: {exc}", reason="bad_raw")
    else:
        if not url:
            return _err("Provide either 'url' or 'raw'.", reason="no_target")
        req = HttpRequest(method=method.upper(), url=url, headers=headers or {},
                          json_body=json_body, body=body)

    scope_err = _url_in_scope(req.url)
    if scope_err:
        return _err(scope_err, reason="out_of_scope")

    principal, role_err = _resolve_role(as_role)
    if role_err:
        return _err(role_err, reason="unknown_role")

    try:
        result = await fuzz(req, position, payloads, role_manager.request_as,
                            principal, max_payloads=max(1, min(max_payloads, 500)))
    except Exception as exc:
        return _err(f"fuzz failed: {exc}", reason="send_error")
    return {"ok": True, "as_role": as_role or "anonymous", "url": req.url, **result}
