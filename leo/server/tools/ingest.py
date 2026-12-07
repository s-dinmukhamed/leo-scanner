"""Session/schema ingest MCP tools: import an auth session, ingest an API schema."""

from __future__ import annotations

import logging
from urllib.parse import urlparse


from ...models import Finding, OracleType, ScannerResult, ScannerStatus, Severity
from ...schema_ingest import SchemaIngestError, ingest_text

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.ingest")

__all__ = [
    'import_session',
    'ingest_schema',
]


@mcp.tool()
def import_session(
    role: str,
    cookie: str = "",
    authorization: str = "",
    privilege: int = 1,
    canary: str = "",
    origin: str = "",
) -> dict:
    """Import a logged-in browser session as a scan principal (universal auth escape hatch).

    For logins the scanner can't drive itself — OTP/SMS, SSO, MFA, captcha, multi-step
    or JS-rendered forms — log in once in your browser, then register the session here:

      * ``cookie``: the Cookie header from DevTools → Application → Cookies, e.g.
        ``"PHPSESSID=abc123; remember=def"``.
      * ``authorization``: a bearer/token header value for token-based apps, e.g.
        ``"Bearer eyJ..."``.
      * ``origin``: exact application origin for these credentials (including scheme
        and non-default port). Credentials are never sent to a different origin.
      * ``canary`` (recommended for IDOR): a string unique to THIS account's private
        data — its email, username, or a distinctive profile value. The access-control
        agent then confirms IDOR **decisively**: if another principal's response contains
        this principal's canary, it is provably reading their data (zero false positives,
        far stronger than response similarity). Import two accounts each with its own
        canary to hunt horizontal IDOR/BOLA behind the login.

    The role becomes immediately usable — no ``roles.yaml`` edit, no restart.

    """
    try:
        _register_session(role, cookie, authorization, privilege, canary, origin)
    except ValueError as exc:
        return _err(str(exc), reason="empty_session")
    except Exception as exc:  # defensive: malformed cookie, etc.
        return _err(f"Failed to import session: {exc}", reason="import_error")
    return {
        "ok": True,
        "role": role,
        "privilege": int(privilege),
        "canary_registered": bool(canary.strip()),
        "origin": origin or None,
        "principals": role_manager.list_roles(),
        "note": (
            f"Session imported for role='{role}'. Proceed with BOLA/BFLA/authed chain immediately."
            + ("" if canary.strip() else
               " Tip: pass `canary` (this account's email/username) for decisive IDOR confirmation.")
        ),
    }
@mcp.tool()
async def ingest_schema(
    job_id: str,
    spec_text: str = "",
    spec_url: str = "",
    role: str = "",
) -> dict:
    """Ingest an OpenAPI/Swagger/GraphQL schema to seed the job's API attack surface.

    Where the crawler *discovers* endpoints by walking links, this *declares* them
    from a machine-readable contract — recovering precise parameter **types** (so a
    real id is substituted, not guessed) and **producer→consumer** identifier flows
    (an endpoint that returns ``orderId`` paired with ``GET /orders/{orderId}``),
    the exact seed an authz-replay/BOLA pass needs. REST endpoints (with concrete,
    in-scope example URLs) merge into the surface ``run_access_control_scan`` /
    ``run_bola_scan`` consume — no extra wiring. GraphQL schemas (introspection JSON
    or SDL) yield typed operations with ready-to-POST documents instead.

    Provide the schema one of two ways:
      * ``spec_text``: paste the JSON / YAML / GraphQL-SDL document inline.
      * ``spec_url``: a URL on the job's target host to GET it from (e.g.
        ``/openapi.json``, ``/swagger.json``, ``/v3/api-docs``); ``role`` optionally
        fetches it authenticated. (For GraphQL, paste the introspection result as
        ``spec_text``.)

    Example URLs are always pinned to the job's target host (the spec's declared
    host is ignored) so everything stays in scope. Then run
    ``run_access_control_scan(job_id)`` / ``run_bola_scan(job_id, role)``.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    text = spec_text.strip()
    if not text and spec_url.strip():
        url = spec_url.strip()
        if not _host_in_job_scope(job, urlparse(url).hostname):
            return _err("spec_url host must be the job target or a discovered in-scope host.", reason="out_of_scope")
        principal = role.strip() or None
        if principal and not role_manager.has_role(principal):
            return _err(f"Unknown role '{principal}'.", reason="unknown_role")
        try:
            resp = await role_manager.request_as(principal, "GET", url)
            text = resp.text
        except Exception as exc:  # network / auth — defensive
            return _err(f"Failed to fetch spec_url: {exc}", reason="fetch_error")
    if not text:
        return _err("Provide spec_text or spec_url.", reason="empty_spec")

    try:
        result = ingest_text(text, job_id=job_id, target=job.target)
    except SchemaIngestError as exc:
        return _err(f"Could not parse schema: {exc}", reason="bad_schema")

    # Attach as a surface source so combined_endpoint_map merges it (like katana).
    finding = Finding(
        scanner="schema_ingest",
        category="surface",
        target=job.target,
        host=urlparse(job.target).hostname or "",
        name=f"API schema ingested ({result.stats.spec_format})",
        description=(
            f"{result.stats.operations} operations / {result.stats.endpoints} endpoints "
            f"and {result.stats.links} producer→consumer links from the API contract."
        ),
        severity=Severity.INFO,
        oracle_type=OracleType.CONTRACT,
        raw={
            "endpoints_detail": result.endpoints_detail(),
            "links": [l.model_dump(mode="json") for l in result.links],
            "graphql_operations": [o.model_dump(mode="json") for o in result.graphql_operations],
            "stats": result.stats.model_dump(mode="json"),
        },
    )
    job.results.append(ScannerResult(
        scanner="schema_ingest", category="surface", status=ScannerStatus.DONE,
        findings=[finding], summary=f"{result.stats.endpoints} endpoints from schema",
    ))
    is_graphql = result.stats.spec_format == "graphql"
    note = (
        f"Ingested {result.stats.endpoints} endpoints and {result.stats.links} "
        "producer→consumer links into the surface. Run run_access_control_scan(job_id) "
        "or run_bola_scan(job_id, role) to test them for IDOR/BOLA."
    )
    if is_graphql:
        note = (
            f"Ingested {result.stats.graphql_operations} GraphQL operations and "
            f"{result.stats.links} producer→consumer links. Each id-taking operation "
            "carries a ready-to-POST document; use run_graphql_scan(job_id, endpoint) "
            "to confirm introspection, then replay the documents across principals."
        )
    return {
        "ok": True,
        "job_id": job_id,
        "stats": result.stats.model_dump(mode="json"),
        "links": [l.model_dump(mode="json") for l in result.links],
        "graphql_operations": [o.model_dump(mode="json") for o in result.graphql_operations],
        "note": note,
    }
