"""Injection & web-vuln MCP tools: SSRF, CSRF, CORS, web-inject, GraphQL scan, mass-assign, stored-XSS cross-role, Log4Shell, race condition."""

from __future__ import annotations

import logging
from urllib.parse import urlparse


from ...oast import build_oast_client
from ...models import ScannerResult, ScannerStatus
from ...graphql_scan import GraphqlConfig, GraphqlScanner
from ...log4shell import Log4ShellConfig, Log4ShellScanner
from ...massassign import MassAssignConfig, MassAssignScanner
from ...race_condition import RaceConditionConfig, RaceConditionScanner
from ...stored_xss_crossrole import (
    LiveKatanaHeadlessRunner,
    StoredXssCrossRoleConfig,
    StoredXssCrossRoleScanner,
    XssFieldTarget,
    XssViewTarget,
)
from ...ssrf_metadata import SsrfMetadataScanner, url_param_candidates
from ...cors import CorsScanner
from ...csrf import CsrfScanner
from ...webinject import WebInjectScanner
from ...surface import combined_endpoint_map

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.injection")

__all__ = [
    'run_ssrf_scan',
    'run_csrf_scan',
    'run_cors_scan',
    'run_webinject_scan',
    'run_graphql_scan',
    'run_massassign_update',
    'run_stored_xss_crossrole',
    'run_log4shell_scan',
    'run_race_condition',
]


@mcp.tool()
async def run_ssrf_scan(job_id: str, role: str = "anonymous") -> dict:
    """Test URL-typed parameters for SSRF that reaches cloud metadata (credential theft).

    For every GET endpoint with a URL-like query parameter on the discovered surface,
    substitutes AWS/GCP/Azure metadata URLs and checks whether the response reflects
    metadata or credential markers — confirmed SSRF→metadata is a CRITICAL cloud
    credential leak. Read-only; only the matched marker names are stored, never values.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if role != "anonymous" and not role_manager.has_role(role):
        return _err(f"Unknown role '{role}'.", reason="unknown_role")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No surface. Run discovery/katana/jsrecon first.", reason="no_surface")

    candidates: list[tuple[str, str]] = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        for param in url_param_candidates(url):
            candidates.append((url, param))
    if not candidates:
        return {"ok": True, "findings": [], "stats": {"candidates": 0},
                "note": "No URL-typed parameters on the surface to test for SSRF."}
    # Live OOB collector so params that don't reflect metadata content still confirm
    # via out-of-band callback. Returns None when OAST is disabled/unconfigured — the
    # scan still runs, just without the blind fallback.
    oast_client = await build_oast_client(settings)
    try:
        result = await SsrfMetadataScanner(role_manager, oast=oast_client).run(
            job_id, endpoint_map.base_url, candidates, role=role, timeout=settings.scan_timeout)
    except Exception as exc:  # defensive
        return _err(f"SSRF scan failed: {exc}", reason="ssrf_error")
    finally:
        if oast_client is not None:
            try:
                await oast_client.close()
            except Exception:
                logger.exception("run_ssrf_scan: OAST client close failed for %s", job_id)
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_csrf_scan(job_id: str) -> dict:
    """Check the application-wide CSRF posture (read-only).

    GETs the target and inspects its session cookie's ``SameSite`` flag plus the body
    for an anti-CSRF token. A cookie-authenticated app with neither protection is
    forgeable cross-site on every state-changing endpoint (application-wide CSRF).
    Sends no forged request; only cookie names/flags are recorded, never values.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    try:
        result = await CsrfScanner().run(job_id, job.target, timeout=settings.scan_timeout)
    except Exception as exc:  # defensive
        return _err(f"CSRF scan failed: {exc}", reason="csrf_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_cors_scan(job_id: str) -> dict:
    """Check for a credential-readable CORS misconfiguration (read-only, unauthenticated).

    Sends one benign GET carrying a probe ``Origin`` and inspects the response's CORS
    headers. If the server reflects that attacker origin (or allows ``null``) together
    with ``Access-Control-Allow-Credentials: true``, any website can read the victim's
    authenticated responses cross-site (account data / tokens). Sends no forged
    authenticated request.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    try:
        result = await CorsScanner().run(job_id, job.target, timeout=settings.scan_timeout)
    except Exception as exc:  # defensive
        return _err(f"CORS scan failed: {exc}", reason="cors_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_webinject_scan(job_id: str, staging: bool = False) -> dict:
    """Test the parameterized surface for SSTI and LFI (ACTIVE — sends payloads).

    Injects template-math ({{a*b}}) and path-traversal (../etc/passwd) payloads into
    each parameter and confirms with a deterministic oracle: the computed product
    (SSTI → frequently RCE) or a system-file signature (LFI). Zero false positives.
    Sends attack payloads → requires ``staging=true`` (authorized active testing only).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if not staging:
        return _err(
            "Active payload scan — pass staging=true to run SSTI/LFI on an authorized target.",
            reason="needs_staging",
        )
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface — run a scan with discovery/katana first.", reason="no_surface")
    param_urls = [
        e.examples[0] for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples and (e.params or "?" in e.examples[0])
    ]
    try:
        result = await WebInjectScanner().run(job_id, endpoint_map.base_url, param_urls)
    except Exception as exc:  # defensive
        return _err(f"SSTI/LFI scan failed: {exc}", reason="webinject_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_graphql_scan(
    job_id: str, endpoint: str, role: str = "anonymous", staging: bool = False
) -> dict:
    """Probe a GraphQL endpoint for introspection (and, on staging, query batching).

    Introspection enabled lets an attacker map the whole schema (seeds BOLA/injection).
    With ``staging=true`` it also tests array batching (rate-limit bypass / DoS). The
    introspection probe is read-only; batching is active and staging-gated.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if role != "anonymous" and not role_manager.has_role(role):
        return _err(f"Unknown role '{role}'.", reason="unknown_role")
    # Scope safety: the GraphQL endpoint must be the target, its www-equivalent,
    # or a host the scan already discovered (graphql gateways live on subdomains).
    if not _host_in_job_scope(job, urlparse(endpoint).hostname):
        return _err("GraphQL endpoint host must be the job target or a discovered in-scope host.", reason="out_of_scope")
    cfg = GraphqlConfig(active=bool(staging), staging=bool(staging))
    try:
        result = await GraphqlScanner(role_manager, cfg).run(job_id, job.target, endpoint, role)
    except Exception as exc:  # defensive
        return _err(f"GraphQL scan failed: {exc}", reason="graphql_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_massassign_update(
    job_id: str,
    role: str,
    update_url: str,
    profile_url: str,
    marker_field: str = "isAdmin",
    staging: bool = False,
    behavioral_probe_urls: list[str] | None = None,
) -> dict:
    """Test an update endpoint for mass-assignment privilege escalation (staging only).

    Reads the caller's privilege marker, PATCHes the update endpoint smuggling an admin
    field, then re-reads the marker. A flip from non-admin to admin is a CRITICAL
    self-service privesc. This WRITES to the caller's own object, so it requires
    ``staging=true``; otherwise it is skipped.

    ``behavioral_probe_urls`` — OPTIONAL privileged endpoints (admin/staff-only) on the
    target. When the smuggled flag is NOT reflected back through ``profile_url`` (the
    un-echoed ``isAdmin`` case), the engine confirms BEHAVIORALLY: an endpoint that denied
    the caller (401/403) before the smuggle but returns 2xx after proves the privilege
    flip took even though no readable field echoes it.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if not role_manager.has_role(role):
        return _err(f"Unknown role '{role}'.", reason="unknown_role")
    target_host = urlparse(job.target).hostname
    probe_urls = [u for u in (behavioral_probe_urls or []) if u]
    for u in (update_url, profile_url, *probe_urls):
        if urlparse(u).hostname != target_host:
            return _err(f"'{u}' is not on the job target host.", reason="out_of_scope")
    cfg = MassAssignConfig(
        update_url=update_url, profile_url=profile_url, marker_field=marker_field,
        behavioral_probe_urls=probe_urls,
        active=bool(staging), staging=bool(staging))
    try:
        result = await MassAssignScanner(role_manager, cfg).run(job_id, role)
    except Exception as exc:  # defensive
        return _err(f"Mass-assignment scan failed: {exc}", reason="massassign_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_stored_xss_crossrole(
    job_id: str,
    writer_role: str,
    viewer_role: str,
    fields: list[dict] | None = None,
    views: list[dict] | None = None,
    staging: bool = False,
) -> dict:
    """Test whether writer_role's input renders unescaped in viewer_role's view —
    stored XSS across a role boundary (e.g. student name shown in admin panel).

    ``fields``: list of ``{write_url, field, write_method?, base_body?, fmt?}`` —
    each is a write endpoint + the string field to inject an XSS payload into.
    ``views``: list of ``{view_url, trigger_url?, trigger_method?, trigger_body?}`` —
    each is a page ``viewer_role`` visits (rendered headlessly, real DOM/JS
    execution) that might display ``writer_role``'s object; ``trigger_url`` is an
    optional action ``writer_role`` performs first to surface the object.

    If EITHER is omitted, leo proposes candidates itself (Phase 3.2): it greps
    the JS surface for dangerous DOM sinks (dangerouslySetInnerHTML/innerHTML=/
    v-html/document.write), extracts the field name flowing into each, and
    matches it against discovered write endpoints; ``views`` defaults to GET
    routes whose path suggests a higher-privilege audience (admin/staff/
    teacher/...). This is NAME-MATCHING, not proven data-flow — a wrong guess
    costs nothing since the OAST oracle downstream simply reports no finding
    for it, but a real report should note which targets were auto-suggested.

    Proof is an out-of-band callback from the headless render actually executing
    the payload — not a guess from a response body. Writes content visible to
    another role, so this requires ``staging=true``; otherwise it is skipped.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    for role in (writer_role, viewer_role):
        if not role_manager.has_role(role):
            return _err(f"Unknown role '{role}'.", reason="unknown_role")

    auto_suggested = False
    if not fields or not views:
        from ...deepscan import _fetch_home_and_js
        from ...stored_xss_crossrole import detect_dangerous_sinks, suggest_targets

        emap = job_manager.get_endpoint_map(job_id)
        if emap is None:
            return _err(
                "No endpoint map for this job yet, and fields/views were not "
                "provided — cannot auto-suggest targets.",
                reason="no_surface",
            )
        js_bodies = await _fetch_home_and_js(job.target)
        sinks = detect_dangerous_sinks(js_bodies)
        sug_fields, sug_views = suggest_targets(sinks, emap)
        if not fields:
            fields = [f.model_dump() for f in sug_fields]
            auto_suggested = True
        if not views:
            views = [v.model_dump() for v in sug_views]
            auto_suggested = True
        if not fields or not views:
            return _err(
                "Could not auto-suggest fields/views from the JS surface — no "
                "dangerous DOM sinks or no privileged-looking views were found. "
                "Pass fields/views explicitly.",
                reason="no_candidates",
            )

    target_host = urlparse(job.target).hostname
    urls_to_check = [f.get("write_url", "") for f in fields] + [
        u for v in views for u in (v.get("view_url", ""), v.get("trigger_url", "")) if u
    ]
    out_of_scope = [u for u in urls_to_check if urlparse(u).hostname != target_host]
    if out_of_scope:
        return _err(
            f"URL(s) not on the job target host: {', '.join(out_of_scope)}.",
            reason="out_of_scope",
        )
    try:
        field_targets = [XssFieldTarget(**f) for f in fields]
        view_targets = [XssViewTarget(**v) for v in views]
    except Exception as exc:
        return _err(f"Invalid fields/views: {exc}", reason="bad_request")

    oast_client = await build_oast_client(settings)
    if oast_client is None:
        return _err(
            "No OAST collector configured — stored_xss_crossrole needs a self-hosted "
            "interactsh server (VULNSCAN_OAST_* settings) to detect the callback.",
            reason="no_oast_collector",
        )
    cfg = StoredXssCrossRoleConfig(
        writer_role=writer_role, viewer_role=viewer_role,
        fields=field_targets, views=view_targets,
        active=bool(staging), staging=bool(staging),
    )
    scanner = StoredXssCrossRoleScanner(
        role_manager, oast_client, LiveKatanaHeadlessRunner(), cfg,
    )
    try:
        result = await scanner.run(job_id, job.target)
    except Exception as exc:  # defensive
        return _err(f"Stored XSS cross-role scan failed: {exc}", reason="stored_xss_crossrole_error")
    return {"ok": True, "auto_suggested_targets": auto_suggested, **result.model_dump(mode="json")}
@mcp.tool()
async def run_log4shell_scan(job_id: str) -> dict:
    """Test commonly-logged request headers for JNDI-lookup injection (Log4Shell class).

    Sends ``${jndi:ldap://...}`` / ``${jndi:dns://...}`` payloads via User-Agent,
    X-Forwarded-For, X-Api-Version, Referer, and X-Forwarded-Host across the
    discovered surface. This class has NO in-band oracle — a vulnerable logging
    sink makes an outbound LDAP/DNS lookup with zero observable effect on the HTTP
    response — so proof is exclusively an out-of-band callback to our collector.
    A confirmed hit means the header reaches a JNDI-lookup-capable sink; if the
    backing library is a vulnerable log4j-core (<=2.14.1, CVE-2021-44228) this is
    unauthenticated RCE.

    Needs a self-hosted OAST collector (``VULNSCAN_OAST_*`` settings) — hard-errors
    otherwise, since a run with no collector can neither confirm nor rule anything out.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No surface. Run discovery/katana/jsrecon first.", reason="no_surface")

    oast_client = await build_oast_client(settings)
    if oast_client is None:
        return _err(
            "No OAST collector configured — log4shell needs a self-hosted "
            "interactsh server (VULNSCAN_OAST_* settings) to detect the callback.",
            reason="no_oast_collector",
        )
    try:
        endpoints = []
        seen: set[str] = set()
        for e in endpoint_map.endpoints:
            if e.examples and e.examples[0] not in seen:
                seen.add(e.examples[0])
                endpoints.append(e.examples[0])
        result = await Log4ShellScanner(role_manager, oast_client, Log4ShellConfig()).run(
            job_id, endpoint_map.base_url, endpoints,
        )
    except Exception as exc:  # defensive
        return _err(f"Log4Shell scan failed: {exc}", reason="log4shell_error")
    finally:
        try:
            await oast_client.close()
        except Exception:
            logger.exception("run_log4shell_scan: OAST client close failed for %s", job_id)
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_race_condition(
    job_id: str,
    url: str,
    body: dict | None = None,
    method: str = "POST",
    role: str = "",
    fmt: str = "json",
    concurrency: int = 20,
    staging: bool = False,
) -> dict:
    """Test ONE limited-use action for a race condition / TOCTOU overrun (staging only).

    Point this at a single action the server means to allow at most once (or up to a
    quota): redeeming a one-per-user promo, debiting a balance, booking the last seat,
    consuming a single-use token. leo fires ``concurrency`` identical requests at
    once, then one more sequentially. If several succeed in the burst but the lone
    follow-up is REJECTED, the server enforces the limit sequentially yet the
    concurrent burst bypassed it — a decisive race condition (check-then-act with no
    atomic guard). If the follow-up also succeeds the action isn't actually limited,
    so nothing is reported.

    This is the automatable slice of business-logic testing — you identify the
    limited action (the tool can't know which endpoint carries a real invariant),
    leo proves or clears the concurrency bug. WRITES/consumes the resource, so it
    needs ``staging=true``; otherwise it is skipped. ``body`` is the valid request
    payload; ``fmt`` is ``json`` (default) or ``form``.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    principal = role.strip() or None
    if principal and not role_manager.has_role(principal):
        return _err(f"Unknown role '{principal}'.", reason="unknown_role")
    if urlparse(url).hostname != urlparse(job.target).hostname:
        return _err(f"'{url}' is not on the job target host.", reason="out_of_scope")
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE", "GET"):
        return _err(f"Unsupported method '{method}'.", reason="bad_request")
    try:
        cfg = RaceConditionConfig(
            url=url, method=method.upper(), body=body or {}, fmt=fmt,
            concurrency=concurrency, active=bool(staging), staging=bool(staging),
        )
    except Exception as exc:
        return _err(f"Invalid config: {exc}", reason="bad_request")
    try:
        result = await RaceConditionScanner(role_manager).run(job_id, job.target, cfg, principal)
    except Exception as exc:  # defensive
        return _err(f"Race-condition scan failed: {exc}", reason="race_condition_error")
    # Persist any finding onto the job so correlate/verify/report surface it.
    if result.findings:
        job.results.append(ScannerResult(
            scanner="race_condition", category="business-logic",
            status=ScannerStatus.DONE, findings=result.findings,
            summary=f"{len(result.findings)} race-condition finding(s)",
        ))
    return {"ok": True, **result.model_dump(mode="json")}
