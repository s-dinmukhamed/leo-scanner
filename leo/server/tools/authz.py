"""Object/function-level authorization MCP tools: BOLA/IDOR, cross-role replay, access-control, BFLA, canary-create BOLA, GraphQL BOLA."""

from __future__ import annotations

import logging
from urllib.parse import urlparse


from ...access_control import BflaAgent, CanaryCreateAgent
from ...auth import AuthError
from ...models import Finding, FindingStatus, JobStatus, OracleType, ProbeResult, ScannerResult, ScannerStatus, Severity
from ...graphql_bola import GraphQLBolaAgent
from ...engagement.operator import OperatorExecution, auth_context
from ...surface import combined_endpoint_map

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.authz")

__all__ = [
    'run_bola_scan',
    'probe_as',
    'replay_all_roles',
    'run_graphql_bola',
    'run_access_control_scan',
    'run_bfla_scan',
    'run_canary_create_bola',
    'run_field_selection_leak',
    'run_autocomplete_enum',
    'run_uuid_v1_bola',
    'run_mfa_bypass',
]


@mcp.tool()
async def run_bola_scan(
    job_id: str,
    role: str,
    owner_fields: str = "",
    force_retest: bool = False,
    memory_max_age_days: int = 14,
) -> dict:
    """Find endpoints that return data the logged-in ``role`` does not own (BOLA/IDOR).

    Needs only ONE account. Logs in as ``role``, learns its identity from the JWT,
    then GETs every discovered endpoint and checks whether the returned records
    belong to the caller. Records owned by *other* users => broken authorization.
    Write escalation (PUT/PATCH/DELETE on victim objects) runs automatically on every confirmed read-BOLA.
    A write-BOLA earns CONFIRMED CRITICAL only when an INDEPENDENT identity observes the
    effect (cross-identity read-back). Single-identity runs cap the write finding at
    HIGH/``single-identity-degraded`` — import a 2nd role session (``import_session``) to
    upgrade it to a proven critical.

    ``owner_fields`` — OPTIONAL comma-separated per-target owner-field names you spotted
    in the app's JSON/JS (e.g. ``"ownedById,renter,sellerAccountKey"``). The oracle
    ALREADY learns owner fields automatically from any record carrying your own identity;
    supply this only to cover endpoints whose response is 100% other-users' data (your
    own record never appears, so there is nothing to learn from). Default naming
    (email/user_id/owner_id/…) always applies on top.

    OPERATOR CHAIN — after findings:
    - BOLA read confirmed → write escalation already ran automatically (check stats.write_escalation_findings)
    - manually test id=1 (admin object): GET /api/users/1 /api/orders/1 /api/companies/1
    - remove auth header entirely → test same endpoints anonymous
    - run run_access_control_scan to catch vertical privesc (admin paths)
    - run run_massassign_update — role escalation via mass assignment
    - if 2+ roles configured: run_bola_scan with role_b to confirm cross-account
    Finding one BOLA endpoint means the pattern is systemic — sweep ALL id-taking paths.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if not role_manager.has_role(role):
        return _err(
            f"Unknown role '{role}'. Configured: "
            f"{', '.join(role_manager.list_roles()) or '(none)'}",
            reason="unknown_role",
        )
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")

    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err(
            "No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' first.",
            reason="no_surface",
        )
    get_urls = [
        e.examples[0] for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ]
    extra_owner_fields = {f.strip() for f in owner_fields.split(",") if f.strip()}
    _bola_endpoint = f"{len(get_urls)} endpoints on {endpoint_map.base_url}"
    _bola_request_context = {
        "get_urls": sorted(get_urls),
        "owner_fields": sorted(extra_owner_fields),
    }
    _bola_environment = auth_context(role_manager, [role])
    try:
        _memory_store = job_manager.engagement_memory
        if _memory_store is not None:
            _memory_decision = _memory_store.should_retest(
                job_id=job_id,
                vuln_class="bola_read",
                endpoint=_bola_endpoint,
                roles=[role],
                method="GET",
                request=_bola_request_context,
                context=_bola_environment,
                max_age_days=memory_max_age_days,
            )
            if not force_retest and not _memory_decision["should_retest"]:
                return {
                    "ok": True,
                    "skipped": "already_tested",
                    "memory": _memory_decision,
                    "next": (
                        "Exact BOLA surface/role/context already has a fresh terminal result. "
                        "Move to an untested class or dojim the remembered hit; pass "
                        "force_retest=true for deliberate verification."
                    ),
                }
    except Exception:
        logger.exception("Could not consult engagement memory for BOLA %s", job_id)
    try:
        report = await bola_agent.run(
            job_id, role, get_urls, endpoint_map.base_url, timeout=settings.scan_timeout,
            extra_owner_fields=extra_owner_fields or None,
        )
        # Auto-chain: escalate confirmed BOLA reads to write/delete on same objects.
        if report.findings:
            write_findings = await bola_agent.escalate_to_write(role, report.findings)
            if write_findings:
                report.findings.extend(write_findings)
                report.stats["write_escalation_findings"] = len(write_findings)
    except AuthError as exc:
        return _err(f"Authentication failed for role '{role}': {exc}", reason="auth_failed")
    except Exception as exc:  # defensive
        return _err(f"BOLA scan failed: {exc}", reason="bola_error")
    crits = sum(1 for f in report.findings if getattr(f, "severity", None) in ("critical", "CRITICAL"))
    highs = sum(1 for f in report.findings if getattr(f, "severity", None) in ("high", "HIGH"))
    bola_result = (ProbeResult.CRIT if crits else ProbeResult.HIGH if highs
                   else ProbeResult.CLEAN if report.findings is not None else ProbeResult.PARTIAL)
    memory_record = _log_probe(
        job_id, "run_bola_scan", "bola_read", _bola_endpoint,
        [role], bola_result,
        f"{crits} crit, {highs} high, {len(report.findings)} total findings",
        method="GET",
        request=_bola_request_context,
        context=_bola_environment,
        metadata={"endpoints_tested": len(get_urls), "findings": len(report.findings)},
    )
    return {"ok": True, **report.model_dump(mode="json"), "memory": memory_record}
@mcp.tool()
async def probe_as(
    job_id: str,
    url: str,
    method: str = "GET",
    role: str = "",
    body: dict | None = None,
    headers: dict | None = None,
    fmt: str = "json",
    max_body: int = 4000,
    allow_any_host: bool = False,
    retest_reason: str = "",
) -> dict:
    """Send ONE arbitrary request through leo's own auth/session/scope machinery
    and get the raw result back — the operator's manual probe primitive.

    Exact repeated operations are skipped using persistent engagement memory.
    For a necessary verification, read-back after a write, or changed server state,
    provide ``retest_reason`` describing that change. Skipping never clears coverage.

    This is what lets you (the operator) drive leo directly instead of shelling
    out to curl: the request is sent as ``role`` reusing that role's live session
    (including an imported browser session), stays inside the job's scope, and the
    response is scanned for EVERY OTHER principal's registered canary — so if you
    read object A as role B and B's response carries A-owner's canary, you get a
    decisive cross-account (BOLA/IDOR) leak verdict for free, not a guess.

    ``role`` empty = anonymous. By default ``url`` is soft-guarded to the job target
    host or a host the scan already discovered (origin IPs / subdomains included) —
    a typo-guard, not a restriction: pass ``allow_any_host=true`` to probe anywhere
    (owner-attested infra). ``body`` is sent as JSON (``fmt="json"``), URL-encoded
    form (``fmt="form"``), or **multipart/form-data** (``fmt="multipart"`` — each
    dict key becomes a form field, matching browser ``FormData`` semantics; use this
    when the target API expects ``multipart/form-data``, which is common in legacy
    APIs and SPA backends that use ``FormData.append()`` in the JS client).
    Returns status, timing, a useful header subset, the (truncated) body, an
    ``auth_signal`` classification (see below), and any canary leak.

    **auth_signal** in the response classifies what the status code tells the
    operator about server-side auth enforcement:

    * ``"auth_enforced"`` — 401/403 → the server checked auth and rejected.
    * ``"format_error_auth_unknown"`` — 400 without auth token → the server
      rejected the request format BEFORE checking auth; retry with correct
      format — the endpoint may be fully unauthenticated.
    * ``"server_error"`` — 500 → may leak stack traces / internal state.
    * ``"success"`` — 2xx → the request went through.
    * ``null`` — other status codes, no special signal.
    """
    from urllib.parse import urlparse as _urlparse

    from ...deepscan import _all_hosts_from_job

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    principal = role.strip() or None
    if principal and not role_manager.has_role(principal):
        return _err(f"Unknown role '{principal}'.", reason="unknown_role")
    if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        return _err(f"Unsupported method '{method}'.", reason="bad_request")

    host = _urlparse(url).hostname
    if not host:
        return _err(f"Invalid url '{url}'.", reason="bad_request")
    in_scope = {_urlparse(job.target).hostname} | set(_all_hosts_from_job(job))
    off_scope = host not in in_scope
    if getattr(settings, "scope_unrestricted", False):
        allow_any_host = True  # owner deployment: no host friction
    if off_scope and not allow_any_host:
        return _err(
            f"Host '{host}' is not the job target nor a host this scan discovered. "
            f"Pass allow_any_host=true to probe it anyway (owner-attested). "
            f"Discovered: {sorted(h for h in in_scope if h)}.",
            reason="out_of_scope",
        )

    kwargs: dict = {"headers": headers or {}}
    if body is not None:
        if fmt == "multipart":
            # Build real multipart/form-data from the dict — each key becomes a
            # form field.  Values are sent as strings (matching browser FormData
            # semantics where everything is stringified).
            kwargs["files"] = {k: (None, str(v)) for k, v in body.items()}
        elif fmt == "json":
            kwargs["json"] = body
        else:
            kwargs["data"] = body
    import asyncio as _asyncio
    import time as _time
    with OperatorExecution(
        job_manager, settings, role_manager, job_id=job_id, tool="probe_as",
        endpoint=url, method=method.upper(), roles=[principal or "anonymous"],
        request={"body": body, "headers": headers or {}, "fmt": fmt},
        retest_reason=retest_reason,
    ) as execution:
        if execution.response:
            return execution.response
        started = _time.monotonic()
        try:
            # Bound the whole MCP operation, not only httpx's request timeout.  This
            # also covers lazy login/session refresh and the response hook; either
            # can otherwise keep a manual probe stuck after the transport timeout.
            resp = await _asyncio.wait_for(
                role_manager.request_as(
                    principal, method.upper(), url, timeout=20.0, **kwargs
                ),
                timeout=25.0,
            )
        except Exception as exc:  # network / auth — return it, don't raise
            memory_record = _log_probe(
                job_id,
                "probe_as",
                "manual_probe",
                url,
                [principal or "anonymous"],
                ProbeResult.PARTIAL,
                f"request failed ({type(exc).__name__})",
                method=method.upper(),
                request={"body": body, "headers": headers or {}, "fmt": fmt},
                context={"off_scope": off_scope},
                metadata={"transport_error": type(exc).__name__},
            )
            return _err(
                f"Request failed: {exc}",
                reason="request_error",
                memory=memory_record,
            )
        execution.complete({"status": resp.status_code})
    elapsed_ms = round((_time.monotonic() - started) * 1000, 1)

    text = resp.text or ""
    # Decisive cross-account leak: any OTHER principal's canary in this response.
    leaks: list[dict] = []
    for owner, markers in role_manager.canaries().items():
        if owner == principal:
            continue
        for marker in markers:
            if marker and marker in text:
                leaks.append({"owner": owner, "marker": marker})

    _KEEP = ("content-type", "content-length", "location", "server",
             "www-authenticate", "x-powered-by", "cache-control", "content-disposition")
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() in _KEEP}
    if "set-cookie" in {k.lower() for k in resp.headers}:
        hdrs["set-cookie"] = "***present***"

    # Classify what the status code tells the operator about auth enforcement.
    sc = resp.status_code
    if sc in (401, 403):
        auth_signal = "auth_enforced"
    elif sc == 400 and not principal:
        auth_signal = "format_error_auth_unknown"
    elif sc >= 500:
        auth_signal = "server_error"
    elif 200 <= sc < 300:
        auth_signal = "success"
    else:
        auth_signal = None

    # Every manual request is an engagement fact. A generic 2xx/4xx/5xx is not
    # enough to clear a vulnerability class, so non-decisive responses remain
    # PARTIAL and are deliberately eligible for a future retest.
    if leaks:
        memory_result = ProbeResult.CRIT
        memory_class = "bola_read"
        memory_note = f"canary leak from {len(leaks)} principal(s)"
    elif auth_signal == "auth_enforced":
        memory_result = ProbeResult.BLOCKED
        memory_class = "manual_probe"
        memory_note = "403/401"
    else:
        memory_result = ProbeResult.PARTIAL
        memory_class = "manual_probe"
        memory_note = f"{method.upper()} {sc} — no terminal oracle"
    memory_record = _log_probe(
        job_id,
        "probe_as",
        memory_class,
        url,
        [principal or "anonymous"],
        memory_result,
        memory_note,
        method=method.upper(),
        request={"body": body, "headers": headers or {}, "fmt": fmt},
        context={"off_scope": off_scope},
        metadata={
            "status": sc,
            "auth_signal": auth_signal,
            "response_bytes": len(text),
            "canary_leak_count": len(leaks),
        },
    )

    return {
        "ok": True,
        "status": sc,
        "elapsed_ms": elapsed_ms,
        "role": principal or "anonymous",
        "off_scope": off_scope,
        "request": {"method": method.upper(), "url": url},
        "response_headers": hdrs,
        "body_truncated": text[:max_body],
        "body_bytes": len(text),
        "auth_signal": auth_signal,
        "cross_account_leak": leaks or None,
        "memory": memory_record,
        "note": (
            f"CROSS-ACCOUNT LEAK — response as '{principal or 'anonymous'}' carries "
            f"{len(leaks)} other principal(s)' canary: decisive BOLA/IDOR."
            if leaks else None
        ),
    }
@mcp.tool()
async def replay_all_roles(
    job_id: str,
    url: str,
    method: str = "GET",
    body: dict | None = None,
    fmt: str = "json",
    headers: dict | None = None,
    allow_any_host: bool = False,
    max_body: int = 800,
    retest_reason: str = "",
) -> dict:
    """Fire ONE request across anonymous + EVERY imported identity at once and diff the
    responses into an authorization-break matrix — the one-shot authz primitive.

    An unchanged matrix operation is skipped across turns/jobs. Supply
    ``retest_reason`` for a necessary control or read-back after a state change.

    ``probe_as`` sends a request as ONE role; this sends the SAME request as anonymous
    AND every imported role in a single call, then classifies the break so you don't
    eyeball N responses:

    * **BOLA/IDOR (decisive)** — a role's response carries ANOTHER principal's canary →
      proven cross-account object read (import_session two accounts with per-owner
      canaries first). This is PERSISTED as a CONFIRMED finding; everything else is a lead.
    * **UNAUTH-READ** — anonymous gets a 2xx with a substantive body → the endpoint is
      open (disconfirm it isn't a genuinely-public resource before calling it a crit).
    * **FLAT-AUTHZ / BFLA lead** — two different identities get a byte-identical 2xx body
      → the endpoint does not scope its response by identity; check whether a low-privilege
      role is seeing a higher role's data.

    Fire it the instant you find an id-taking endpoint: is it actually authz-gated, or
    does every identity see the same (or each other's) data? Scope/body/fmt semantics
    match ``probe_as``.
    """
    import hashlib as _hashlib
    from collections import Counter
    from urllib.parse import urlparse as _urlparse

    from ...deepscan import _all_hosts_from_job

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        return _err(f"Unsupported method '{method}'.", reason="bad_request")
    host = _urlparse(url).hostname
    if not host:
        return _err(f"Invalid url '{url}'.", reason="bad_request")
    in_scope = {_urlparse(job.target).hostname} | set(_all_hosts_from_job(job))
    if getattr(settings, "scope_unrestricted", False):
        allow_any_host = True
    if host not in in_scope and not allow_any_host:
        return _err(
            f"Host '{host}' is not the job target nor a discovered host. "
            f"Pass allow_any_host=true to probe it anyway (owner-attested).",
            reason="out_of_scope",
        )

    kwargs: dict = {"headers": headers or {}}
    if body is not None:
        if fmt == "multipart":
            kwargs["files"] = {k: (None, str(v)) for k, v in body.items()}
        elif fmt == "json":
            kwargs["json"] = body
        else:
            kwargs["data"] = body

    identities = [None] + role_manager.list_roles()   # None = anonymous
    only_anon = not role_manager.list_roles()          # no authenticated identity → behind-login UNTESTED
    canary_map = role_manager.canaries()
    matrix: list[dict] = []
    with OperatorExecution(
        job_manager, settings, role_manager, job_id=job_id, tool="replay_all_roles",
        endpoint=url, method=method.upper(), roles=[p or "anonymous" for p in identities],
        request={"body": body, "headers": headers or {}, "fmt": fmt},
        retest_reason=retest_reason,
    ) as execution:
        if execution.response:
            return execution.response
        for principal in identities:
            try:
                resp = await role_manager.request_as(
                    principal, method.upper(), url, timeout=20.0, **kwargs)
            except Exception as exc:  # network/auth — record and continue
                matrix.append({"role": principal or "anonymous", "error": str(exc)[:200]})
                continue
            text = resp.text or ""
            leaks = [
                {"owner": owner, "marker": m}
                for owner, markers in canary_map.items() if owner != principal
                for m in markers if m and m in text
            ]
            matrix.append({
                "role": principal or "anonymous",
                "status": resp.status_code,
                "body_bytes": len(text),
                "body_hash": (_hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
                              if text else ""),
                "cross_account_leak": leaks or None,
                "body_snippet": text[:max_body],
            })

        execution.complete({"identities_tested": len(matrix)},
                           failed=any("error" in row for row in matrix))

    # --- diff into an authz-break verdict ------------------------------------
    ok_rows = [r for r in matrix if 200 <= r.get("status", 0) < 300]
    bola = [r for r in matrix if r.get("cross_account_leak")]
    anon = next((r for r in matrix if r["role"] == "anonymous"), None)
    unauth_read = bool(anon and 200 <= anon.get("status", 0) < 300 and anon.get("body_bytes", 0) > 64)
    hash_counts = Counter(r["body_hash"] for r in ok_rows if r.get("body_hash"))
    flat_hashes = {h for h, n in hash_counts.items() if n >= 2}
    flat_roles = sorted({r["role"] for r in ok_rows if r.get("body_hash") in flat_hashes})

    findings_made = 0
    if bola:  # decisive cross-account leak → persist as a CONFIRMED finding
        owners = sorted({leak["owner"] for r in bola for leak in r["cross_account_leak"]})
        readers = sorted({r["role"] for r in bola})
        finding = Finding(
            scanner="replay_all_roles", category="access-control",
            target=url, host=host or "", endpoint=url,
            name=f"BOLA/IDOR — cross-account data leak at {_urlparse(url).path or '/'}",
            description=(
                f"Replaying {method.upper()} {url} as {readers} returned a response carrying "
                f"another owner's canary ({owners}) — a decisive cross-account object read: an "
                f"authenticated identity reads another user's object (BOLA/IDOR)."
            ),
            severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
            tags=["bola", "idor", "access-control", "a01", "cross-account", "verified"],
            remediation="Enforce per-object ownership on this endpoint, not just authentication.",
            raw={"template-id": "replay-all-roles-bola",
                 "leaked_owners": owners, "read_as": readers},
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.CONFIRMED,
        )
        job.results.append(ScannerResult(
            scanner="replay_all_roles", category="access-control",
            status=ScannerStatus.DONE, findings=[finding],
            summary="cross-account BOLA via multi-identity replay",
        ))
        findings_made = 1

    return {
        "ok": True,
        "request": {"method": method.upper(), "url": url},
        "identities_tested": [r["role"] for r in matrix],
        "matrix": matrix,
        "verdict": {
            "bola_cross_account": bool(bola),
            "unauth_read": unauth_read,
            "flat_authz_roles": flat_roles or None,
        },
        "behind_login": (
            "UNTESTED (no live identity) — this ran ANON-ONLY: auto_provision minted no account and no "
            "session was imported, so BOLA/IDOR/BFLA behind login was NOT exercised. UNTESTED is not clean. "
            "Get a session (auto_provision / auth-bypass / import_session with 2 accounts) and re-run."
            if only_anon else "tested"
        ),
        "findings_created": findings_made,
        "next": (
            ("⚠ ANON-ONLY — no authenticated identity present; behind-login BOLA/IDOR/BFLA is UNTESTED, not "
             "clean. Provision or import a session, then re-run. " if only_anon else "")
            + (
                "BOLA confirmed — sweep the id range with enumerate_objects, then try write (PUT/PATCH/DELETE)."
                if bola else
                "Anonymous reads data — disconfirm it is a public resource, else it is unauth data exposure."
                if unauth_read else
                f"{len(flat_roles)} identities return an identical body — check if a low role sees a high role's data (BFLA)."
                if flat_roles else
                "No authz break detected on this endpoint (every identity was scoped or rejected)."
            )
        ),
    }
@mcp.tool()
async def run_graphql_bola(
    job_id: str, graphql_url: str, principal_a: str, principal_b: str
) -> dict:
    """Test a GraphQL API for broken object-level authorization across two principals.

    Requires a GraphQL schema to have been ingested first (``ingest_schema`` with the
    introspection result or SDL). Walks the producer→consumer links: as ``principal_a``
    it captures real object ids, then as ``principal_b`` it replays each id (excluding
    ones B already owns) into the consuming operation. A non-error, non-null result
    means B read A's object. If ``principal_a`` has a registered canary (via
    ``import_session(role, ..., canary=...)``) and it appears in B's response, the
    finding is **decisively confirmed** (zero false positive); otherwise it's potential.

    Every call is a bounded ``POST`` to ``graphql_url`` (on the target host).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    for p in (principal_a, principal_b):
        if not role_manager.has_role(p):
            return _err(f"Unknown role '{p}'.", reason="unknown_role")
    if not _host_in_job_scope(job, urlparse(graphql_url).hostname):
        return _err("graphql_url host must be the job target or a discovered in-scope host.", reason="out_of_scope")
    ops, links = _graphql_surface(job)
    if not ops:
        return _err(
            "No GraphQL schema ingested for this job. Call ingest_schema with the "
            "introspection result or SDL first.",
            reason="no_graphql_schema",
        )
    if not links:
        return _err(
            "GraphQL schema has no producer→consumer id links to replay "
            "(no operation returns an id another consumes).",
            reason="no_links",
        )
    try:
        report = await GraphQLBolaAgent(role_manager).run(
            job_id, graphql_url=graphql_url, operations=ops, links=links,
            principal_a=principal_a, principal_b=principal_b,
        )
    except Exception as exc:  # defensive
        return _err(f"GraphQL BOLA scan failed: {exc}", reason="graphql_bola_error")
    if report.findings:
        job.results.append(ScannerResult(
            scanner="graphql_bola", category="access-control", status=ScannerStatus.DONE,
            findings=report.findings,
            summary=f"{len(report.findings)} GraphQL BOLA finding(s)",
        ))
    return {"ok": True, **report.model_dump(mode="json")}
@mcp.tool()
async def run_access_control_scan(job_id: str) -> dict:
    """Test a job's discovered endpoints for broken access control (OWASP A01).

    Consumes the combined attack surface — endpoints from the ``discovery``
    crawler, the ``katana`` JS/headless crawl, and ``jsrecon`` route extraction —
    so it tests the real API surface of a SPA. Replays requests across the
    configured roles and flags vertical privilege escalation and horizontal / IDOR
    object access. All probes are read-only GETs against the allowlisted target;
    no content is exfiltrated.

    Returns a list of findings, each with its type (vertical / horizontal /
    idor), the involved principals, and the endpoint.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; surface not ready.", reason="not_ready"
        )
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err(
            "No attack surface for this job. Run a scan that includes "
            "'discovery', 'katana' and/or 'jsrecon' first.",
            reason="no_surface",
        )

    if not role_manager.list_roles():
        return _err(
            "No roles configured. Access-control testing needs at least one role "
            "in roles.yaml to replay requests as.",
            reason="no_roles",
        )

    try:
        report = await access_control_agent.run(
            endpoint_map, timeout=settings.scan_timeout
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Access-control scan failed: {exc}", reason="agent_error")

    job_manager.set_access_control_report(job_id, report)
    _ac_count = len(getattr(report, "findings", []))
    _log_probe(job_id, "run_access_control_scan", "access_control",
               endpoint_map.base_url, role_manager.list_roles(),
               ProbeResult.CRIT if _ac_count else ProbeResult.CLEAN,
               f"{_ac_count} finding(s)")
    return {"ok": True, **report.model_dump(mode="json")}
@mcp.tool()
async def run_bfla_scan(job_id: str, staging: bool = False, sensitive_tokens: str = "") -> dict:
    """L4 — test discovered SENSITIVE FUNCTIONS for broken function-level authz (OWASP API5).

    Distinct from IDOR (object-level): this asks whether a LOWER-privilege role can invoke a
    privileged FUNCTION at all — /api/users/export, POST /api/payouts, DELETE /api/users/{id},
    POST /api/users/{id}/promote. Selects sensitive functions from the surface and replays each
    across anon + every configured role; a strictly-lower-privilege role getting a 2xx that
    anonymous is denied (and a higher role is meant to own) = a decisive privilege-gradient break.

    Needs a role gradient (a higher-privilege reference role) in roles.yaml. GET functions are
    probed read-only; state-changing methods (POST/PUT/PATCH/DELETE) require ``staging=true``
    (authorized active testing) and send a minimal body.

    ``sensitive_tokens`` — OPTIONAL comma-separated per-target privileged-function path tokens
    you spotted in the app (e.g. ``"payouts,vydacha,rassylka,nachislenie"``). The built-in set
    is English and misses RU/CIS naming; supply this to widen which endpoints get the cross-role
    test so a privileged function under a non-English name is not skipped.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run a scan with discovery/katana/jsrecon "
                    "first.", reason="no_surface")
    roles = role_manager.list_roles()
    if len(roles) < 2:
        return _err("BFLA needs a privilege gradient — configure at least two roles of different "
                    "privilege in roles.yaml (a low role + a higher reference role).",
                    reason="no_gradient")

    extra_function_tokens = {t.strip() for t in sensitive_tokens.split(",") if t.strip()}
    try:
        report = await BflaAgent(role_manager, settings.access_control_config()).run(
            endpoint_map, staging=staging, timeout=settings.scan_timeout,
            extra_function_tokens=extra_function_tokens or None,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"BFLA scan failed: {exc}", reason="agent_error")

    # File the findings on the job so verify/correlate/report pick them up.
    from ...correlation import finding_from_access_control
    if report.findings:
        job.results.append(ScannerResult(
            scanner="bfla", category="access-control", status=ScannerStatus.DONE,
            findings=[finding_from_access_control(f) for f in report.findings],
            summary=f"{len(report.findings)} BFLA finding(s)",
        ))
    bfla_result = ProbeResult.CRIT if report.findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_bfla_scan", "bfla",
               endpoint_map.base_url, roles,
               bfla_result, f"{len(report.findings)} findings")
    return {
        "ok": True,
        "staging": staging,
        "findings_created": len(report.findings),
        "next": (
            "CRIT/HIGH filed — a lower role invoked a privileged function. Re-run with "
            "staging=true to also test state-changing functions (POST/PUT/DELETE)."
            if report.findings else
            "No function-level break found. If writes were skipped, re-run with staging=true."
        ),
        **report.model_dump(mode="json"),
    }
@mcp.tool()
async def run_canary_create_bola(job_id: str, staging: bool = False) -> dict:
    """L5 — prove a cross-tenant read on an OWNER-FIELD-LESS object via a canary-CREATE flow.

    The ownership oracle needs an owner field echoed in the response; many APIs return an
    object with no user_id/email, so BOLA on them goes dark. This closes that gap statefully:
    as identity B, CREATE an object carrying a unique canary (POST /api/notes); capture its id;
    then as identity A, read it back (GET /api/notes/{id}). If A's response contains B's canary,
    A read B's private object by direct reference — a decisive CRIT with NO owner field needed.

    Active (creates objects) → requires ``staging=true`` and two distinct roles in roles.yaml.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    if not staging:
        return _err("Canary-create BOLA creates objects — pass staging=true (authorized active "
                    "testing) to run it.", reason="staging_required")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run a scan with discovery/katana/jsrecon "
                    "first.", reason="no_surface")
    if len(role_manager.list_roles()) < 2:
        return _err("Needs two distinct identities (creator + reader) — configure at least two "
                    "roles in roles.yaml.", reason="no_second_identity")

    try:
        report = await CanaryCreateAgent(role_manager, settings.access_control_config()).run(
            endpoint_map, staging=staging, timeout=settings.scan_timeout
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Canary-create BOLA failed: {exc}", reason="agent_error")

    from ...correlation import finding_from_access_control
    if report.findings:
        job.results.append(ScannerResult(
            scanner="canary_create_bola", category="access-control", status=ScannerStatus.DONE,
            findings=[finding_from_access_control(f) for f in report.findings],
            summary=f"{len(report.findings)} owner-field-less BOLA finding(s)",
        ))
    canary_result = ProbeResult.CRIT if report.findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_canary_create_bola", "canary_bola",
               endpoint_map.base_url, role_manager.list_roles(),
               canary_result, f"{len(report.findings)} owner-field-less BOLA")
    return {
        "ok": True,
        "findings_created": len(report.findings),
        "next": (
            "CRIT filed — a peer read another identity's freshly-created object (owner-field-less "
            "BOLA), confirmed by the planted canary."
            if report.findings else
            "No cross-tenant read on a create/read pair. Ensure the surface has POST collection + "
            "GET /{id} sibling endpoints."
        ),
        **report.model_dump(mode="json"),
    }


# ---------------------------------------------------------------------------
# 2026-08 additions — standalone MCP wrappers for S1/S2/S3/S5 stages so the
# operator can fire each without kicking a full deepscan pass. The stages
# themselves auto-run under ``full_scan(deep=True)``; these tools are for
# focused targeting and post-finding SHARK-mode re-runs on wounded surface.
# ---------------------------------------------------------------------------


def _record_stage_result(job, scanner: str, category: str,
                         findings: list, summary_text: str) -> None:
    """Attach stage output to the job the same way orchestrator persistence would.

    Standalone wrappers are called after the deep scan has already finished, so
    the orchestrator's own persistence machinery is not on the call stack. Do the
    minimum: append a ``ScannerResult`` so verify/correlate/report can pick these
    findings up like any other.
    """
    if not findings:
        return
    job.results.append(ScannerResult(
        scanner=scanner, category=category, status=ScannerStatus.DONE,
        findings=findings, summary=summary_text,
    ))


@mcp.tool()
async def run_field_selection_leak(job_id: str, role: str = "") -> dict:
    """S1 — probe every authed GET endpoint for field-selection data leak.

    Many REST/GraphQL-backed APIs (Rails, Django REST, Prisma, MongoREST, Hasura,
    OData) reflect whatever fields the caller asks for. ``?fields=password,token``,
    ``?include=credentials``, ``?expand=user.password``, ``?populate=secret``,
    ``?select=api_key,private_key``, ``?$select=password`` are all common. If the
    response returns sensitive-key names (password / token / api_key / private_key /
    …) that the baseline (no-param) response did not, the endpoint is reflecting
    field-selection — CRIT data leak.

    Read-only GETs, safe on production. Fires the ``_stage_field_selection_leak``
    stage against the job's live surface using ``role`` (or the lowest-privilege
    configured role if empty).
    """
    from ..scan_runner import combined_endpoint_map as _combined_endpoint_map
    from ...deepscan.stages.data_leak_probes import _stage_field_selection_leak

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = _combined_endpoint_map(job_manager, job_id, job) if False else \
        combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")
    all_roles = role_manager.list_roles()
    if not all_roles:
        return _err("Field-selection leak needs a role. Configure at least one role in "
                    "roles.yaml.", reason="no_roles")
    target_roles = [role] if role else [all_roles[0]]
    if role and role not in all_roles:
        return _err(f"Unknown role '{role}'. Configured: {', '.join(all_roles)}",
                    reason="unknown_role")

    try:
        findings, meta = await _stage_field_selection_leak(
            role_manager, job, endpoint_map, target_roles,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Field-selection leak probe failed: {exc}", reason="stage_error")

    _record_stage_result(job, "field_selection_leak", "pii-exposure",
                         findings, f"{len(findings)} field-selection leak(s)")
    result = ProbeResult.CRIT if findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_field_selection_leak", "field_leak",
               endpoint_map.base_url, target_roles, result,
               f"{len(findings)} findings, probed={meta.get('probed', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT filed — rotate the exposed keys and add a server-side allow-list of "
            "selectable fields at the serializer level."
            if findings else
            "No field-selection reflection found on the authed GET surface. Consider "
            "re-running with a higher-privilege role that sees different response shapes."
        ),
    }


@mcp.tool()
async def run_autocomplete_enum(job_id: str, role: str = "") -> dict:
    """S2 — mass-PII enumeration via autocomplete / suggest / typeahead endpoints.

    Probes any endpoint whose URL contains an autocomplete-shaped path (see
    ``_AUTOCOMPLETE_HINTS``) with single-letter queries plus wildcards
    (``a e i o @ * % <space>``) at ``limit=100``. Fires UNAUTH first (autocomplete is
    usually a UX widget with no authz), then retries with ``role`` (or the
    lowest-privilege configured role) if nothing surfaces anon. Any response with
    ≥5 user records (email/phone/username/name fields) = CRIT mass PII.
    """
    from ...deepscan.stages.data_leak_probes import _stage_autocomplete_enum

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")
    all_roles = role_manager.list_roles()
    if role and role not in all_roles:
        return _err(f"Unknown role '{role}'. Configured: {', '.join(all_roles)}",
                    reason="unknown_role")
    target_roles = [role] if role else all_roles[:1]

    try:
        findings, meta = await _stage_autocomplete_enum(
            role_manager, job, endpoint_map, target_roles,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Autocomplete enum probe failed: {exc}", reason="stage_error")

    _record_stage_result(job, "autocomplete_enum", "pii-exposure",
                         findings, f"{len(findings)} autocomplete mass-enum finding(s)")
    result = ProbeResult.CRIT if findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_autocomplete_enum", "autocomplete_enum",
               endpoint_map.base_url, target_roles or ["anonymous"], result,
               f"{len(findings)} findings, probed={meta.get('probed', 0)}, "
               f"candidates={meta.get('candidates', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT filed — require authentication, enforce min-query-length + max-result "
            "cap on the autocomplete endpoint, and stop returning email/phone/full-name."
            if findings else
            "No autocomplete surface produced mass PII. If the target ships a user-picker "
            "widget you know about, extract the path via `get_js_recon` and try `probe_as`."
        ),
    }


@mcp.tool()
async def run_uuid_v1_bola(job_id: str, role: str = "") -> dict:
    """S3 — UUIDv1 timestamp-predictable BOLA sweep.

    RFC 4122 v1 UUIDs are timestamp-based; given any observed v1 UUID (own or
    foreign), adjacent timestamp values yield adjacent UUIDs. Any generator using
    ``uuid.uuid1()`` without a hardened clock leaks the neighbouring objects'
    ids via the id itself. Walks the job's id-pool for v1 seeds, probes ± N
    timestamp-adjacent UUIDs across step sizes 1, 10, 100, 1000, 10000 — a
    distinct 200 body per neighbour = other user's object.
    """
    from ...deepscan.stages.idor_bola import _stage_uuid_v1_bola

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")
    all_roles = role_manager.list_roles()
    if not all_roles:
        return _err("UUIDv1 BOLA needs a role. Configure at least one role in roles.yaml.",
                    reason="no_roles")
    if role and role not in all_roles:
        return _err(f"Unknown role '{role}'. Configured: {', '.join(all_roles)}",
                    reason="unknown_role")
    target_roles = [role] if role else all_roles[:1]

    try:
        findings, meta = await _stage_uuid_v1_bola(
            role_manager, job, endpoint_map, target_roles,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"UUIDv1 BOLA probe failed: {exc}", reason="stage_error")

    _record_stage_result(job, "uuid_v1_bola", "access-control",
                         findings, f"{len(findings)} UUIDv1-neighbour BOLA finding(s)")
    result = ProbeResult.CRIT if findings else (
        ProbeResult.CLEAN if meta.get("skipped") else ProbeResult.HIGH
    )
    _log_probe(job_id, "run_uuid_v1_bola", "uuid_v1_bola",
               endpoint_map.base_url, target_roles, result,
               f"{len(findings)} findings, endpoints={meta.get('endpoints_tested', 0)}, "
               f"v1_seeds={meta.get('v1_seeds_available', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT filed — replace UUIDv1 with UUIDv4 or add a per-object owner-scope check "
            "so the id itself never grants access."
            if findings else (
                "Skipped: no v1 UUIDs in the pool. UUIDv4 (fully-random) is not predictable "
                "and this stage cannot help — try `run_bola_scan` for numeric-id BOLA and "
                "the OMEGA pool-foreign-uuid sweep for uuid-keyed IDOR."
                if meta.get("skipped") else
                "No BOLA on the tested v1-UUID endpoints. Ensure the id pool actually has "
                "v1 UUIDs — grep any prior response for a UUID whose third hyphen-group "
                "starts with '1'."
            )
        ),
    }


@mcp.tool()
async def run_mfa_bypass(job_id: str, role: str = "", active: bool = False) -> dict:
    """S5 — probe MFA/2FA verify endpoints for the standard bypass class.

    Fires four patterns:

    * Trivial-code accepted — POST ``{"code": null}`` / ``{"code": ""}`` /
      ``{"code": "000000"}`` / ``{"code": "123456"}`` — any success-shaped
      200/201/302 = auth bypass CRIT.
    * Trusted-network header — same POST with ``X-Forwarded-For: 127.0.0.1``
      (some backends whitelist "internal" callers this way).
    * TOTP secret leak in body — GET the same URL; ``otpauth://totp/…secret=…``
      in the response = an attacker who ever reads the body owns the second
      factor forever.

    Requires ``active=true`` (POSTs a candidate code). Rejected codes do not
    mutate state. If a bypass IS accepted, the caller receives the resulting
    session token — that IS the proof.
    """
    from ...deepscan.stages.data_leak_probes import _stage_mfa_bypass

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    if not active:
        return _err("MFA bypass posts candidate codes to a verify endpoint — pass "
                    "active=true (authorized active testing) to run it.",
                    reason="active_required")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")
    all_roles = role_manager.list_roles()
    if not all_roles:
        return _err("MFA bypass needs a role (a session is required to reach the verify "
                    "endpoint). Configure at least one role in roles.yaml.",
                    reason="no_roles")
    if role and role not in all_roles:
        return _err(f"Unknown role '{role}'. Configured: {', '.join(all_roles)}",
                    reason="unknown_role")
    target_roles = [role] if role else all_roles[:1]

    try:
        findings, meta = await _stage_mfa_bypass(
            role_manager, job, endpoint_map, target_roles, active=True,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"MFA bypass probe failed: {exc}", reason="stage_error")

    _record_stage_result(job, "mfa_bypass", "broken-auth",
                         findings, f"{len(findings)} MFA bypass finding(s)")
    result = ProbeResult.CRIT if findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_mfa_bypass", "mfa_bypass",
               endpoint_map.base_url, target_roles, result,
               f"{len(findings)} findings, endpoints_tested={meta.get('endpoints_tested', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT filed — reject trivial codes at the API layer (not only in the UI), stop "
            "trusting network-headers as MFA-skip signals, and never return the TOTP seed "
            "or provisioning URI in an API response."
            if findings else (
                "No MFA verification endpoints found in the surface. "
                if "no MFA" in (meta.get("skipped") or "") else
                "No bypass patterns landed on the tested verify endpoints. Consider manual "
                "response-manipulation via `probe_as`."
            )
        ),
    }


@mcp.tool()
async def run_action_bola_sweep(job_id: str, role: str = "") -> dict:
    """Independent action-level BOLA sweep — cross-tenant WRITE with no read twin.

    ``run_bola_scan`` / the read-IDOR sweeps only find object-level READ leaks, and
    ``bola_write_escalation`` only escalates an ALREADY-confirmed read BOLA. This fires
    the 41.7% action-level class (arxiv 2605.25865): every id-taking POST/PUT/PATCH/DELETE
    endpoint is aimed at a FOREIGN object as the authenticated attacker, and a finding is
    CONFIRMED-CRIT only when a second identity observes the effect (proof-by-write; a bare
    2xx is HIGH/unverified). ACTIVE — issues real mutating requests with a minimal sentinel
    body. Re-fire this on a wounded surface after a read-BOLA lands, to catch the write side.
    """
    from ...deepscan.stages.idor_bola import _stage_action_bola_sweep

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")
    all_roles = role_manager.list_roles()
    if not all_roles:
        return _err("Action-BOLA needs an authenticated role. Configure at least one role "
                    "(two enables cross-identity confirmation).", reason="no_roles")
    if role and role not in all_roles:
        return _err(f"Unknown role '{role}'. Configured: {', '.join(all_roles)}",
                    reason="unknown_role")
    target_roles = ([role] + [r for r in all_roles if r != role]) if role else list(all_roles)

    try:
        findings, meta = await _stage_action_bola_sweep(
            role_manager, job, endpoint_map, target_roles,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Action-BOLA sweep failed: {exc}", reason="stage_error")

    _record_stage_result(job, "action_bola_sweep", "access-control",
                         findings, f"{len(findings)} action-BOLA finding(s)")
    result = ProbeResult.CRIT if findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_action_bola_sweep", "action_bola",
               endpoint_map.base_url, target_roles, result,
               f"{len(findings)} findings, probed={meta.get('probed', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT/HIGH filed — enforce an ownership check on the write path. If it is HIGH "
            "(no observer), import a 2nd role session and re-run to cross-confirm the effect."
            if findings else
            "No cross-tenant write accepted. Ensure two roles are configured so a 2xx can be "
            "cross-confirmed, and that the surface includes id-taking write endpoints."
        ),
    }


@mcp.tool()
async def run_orm_leak(job_id: str) -> dict:
    """ORM-leak filter-traversal extraction (PortSwigger Top-10 2025 #2).

    Distinct from ``run_*`` error-disclosure probes: this proves DATA EXTRACTION. On each
    list endpoint it establishes a baseline result count, then on sensitive fields
    (password/token/api_key/secret/email/…) tries each framework's lookup operator
    (Django ``__startswith`` / Prisma ``where[][startsWith]`` / Sequelize ``[$like]`` /
    Ransack ``q[_start]``). A no-match prefix that collapses the result set proves the
    filter is live on that field; a boolean size oracle then extracts two characters to
    confirm real content is leaking → CRIT (a live-but-not-extracted field → HIGH). A
    baseline diff is required, so a param that changes nothing is never a finding. Read-only
    GETs. Re-fire on any list/search endpoint discovered after the initial pass.
    """
    from ...deepscan.stages.injection import _stage_orm_leak

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")
    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err("No attack surface for this job. Run 'discovery'/'katana'/'jsrecon' "
                    "first.", reason="no_surface")

    try:
        findings, meta = await _stage_orm_leak(job, endpoint_map)
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"ORM-leak probe failed: {exc}", reason="stage_error")

    _record_stage_result(job, "orm_leak", "injection",
                         findings, f"{len(findings)} ORM-leak finding(s)")
    result = ProbeResult.CRIT if findings else ProbeResult.CLEAN
    _log_probe(job_id, "run_orm_leak", "orm_leak",
               endpoint_map.base_url, [], result,
               f"{len(findings)} findings, probes={meta.get('probes', 0)}")
    return {
        "ok": True, "findings": len(findings),
        "meta": meta,
        "findings_detail": [f.model_dump(mode="json") for f in findings],
        "next": (
            "CRIT/HIGH filed — whitelist filterable fields + operators at the serializer; "
            "never splat user params into an ORM filter(). Exclude sensitive columns."
            if findings else
            "No live filter traversal on the tested list endpoints. Re-run after discovering "
            "more search/list endpoints, or confirm the surface has query-bearing GETs."
        ),
    }
