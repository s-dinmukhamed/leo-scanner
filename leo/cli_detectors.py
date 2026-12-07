"""Cli Detectors command group for the Leo CLI."""

from urllib.parse import urlparse
from .cli import (
    _append_result,
    _auto_add_to_allowlist,
    _build_ctx,
    _pick_scope_token,
    _require_job_id,
    _resolve_host_stage_ctx,
    _restore_job_into_manager,
    _err_out,
    _progress,
)
async def cmd_access_control(args) -> dict:
    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id

    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    from .surface import combined_endpoint_map
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface for this job. Run a scan with "
                        "discovery/katana/jsrecon first.", reason="no_surface")
    if not ctx.role_manager.list_roles():
        return _err_out("No roles configured. Access-control testing needs at least "
                        "one role (roles.yaml or import-session).", reason="no_roles")
    _progress(f"Running access-control scan on {len(surface.endpoints)} endpoints ...")

    report = await ctx.access_control_agent.run(
        surface, timeout=getattr(ctx.settings, "scan_timeout", None))
    ctx.job_manager.set_access_control_report(job_id, report)

    findings = report.findings if hasattr(report, "findings") else []
    return {
        "ok": True,
        "job_id": job_id,
        "findings": len(findings),
        "report": report.model_dump(mode="json") if hasattr(report, "model_dump") else str(report),
    }


async def cmd_bola(args) -> dict:
    from .auth import AuthError

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id

    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    role = getattr(args, "role", None)
    if not role:
        roles = ctx.role_manager.list_roles()
        role = roles[0] if roles else None
    if not role:
        return _err_out("No role available. Use --role or import a session.", reason="no_role")

    if not ctx.role_manager.has_role(role):
        return _err_out(f"Unknown role '{role}'.", reason="unknown_role")

    from .surface import combined_endpoint_map
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface for this job. Run a scan with "
                        "discovery/katana/jsrecon first.", reason="no_surface")
    get_urls = [e.examples[0] for e in surface.endpoints
                if e.method.upper() == "GET" and e.examples]
    _progress(f"Running BOLA scan as '{role}' on {len(get_urls)} GET endpoints ...")

    try:
        report = await ctx.bola_agent.run(
            job_id, role, get_urls, surface.base_url,
            timeout=getattr(ctx.settings, "scan_timeout", None),
        )
    except AuthError as exc:
        return _err_out(f"Auth failed for '{role}': {exc}", reason="auth_failed")

    findings = report.findings if hasattr(report, "findings") else []
    _append_result(ctx, job, "bola", "access-control", findings)
    return {
        "ok": True,
        "job_id": job_id,
        "role": role,
        "findings": len(findings),
        "report": report.model_dump(mode="json") if hasattr(report, "model_dump") else str(report),
    }


async def cmd_ssrf(args) -> dict:
    from .ssrf_metadata import SsrfMetadataScanner, url_param_candidates
    from .surface import combined_endpoint_map

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id

    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    role = getattr(args, "role", "anonymous") or "anonymous"
    if role != "anonymous" and not ctx.role_manager.has_role(role):
        return _err_out(f"Unknown role '{role}'.", reason="unknown_role")
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface for this job. Run discovery/katana/jsrecon "
                        "first.", reason="no_surface")
    candidates: list[tuple[str, str]] = []
    for e in surface.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        for param in url_param_candidates(url):
            candidates.append((url, param))
    if not candidates:
        return {"ok": True, "job_id": job_id, "findings": 0,
                "note": "No URL-typed parameters on the surface to test for SSRF."}
    scanner = SsrfMetadataScanner(ctx.role_manager)
    result = await scanner.run(job_id, surface.base_url, candidates, role=role,
                               timeout=getattr(ctx.settings, "scan_timeout", None))
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "ssrf_metadata", "ssrf", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_cors(args) -> dict:
    from .cors import CorsScanner

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    scanner = CorsScanner()
    result = await scanner.run(job_id, job.target,
                               timeout=getattr(ctx.settings, "scan_timeout", None))
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "cors", "cors", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_csrf(args) -> dict:
    from .csrf import CsrfScanner

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    scanner = CsrfScanner()
    result = await scanner.run(job_id, job.target,
                               timeout=getattr(ctx.settings, "scan_timeout", None))
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "csrf", "csrf", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_jwt(args) -> dict:
    from .jwtaudit import JwtAuditor

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if not ctx.role_manager.list_roles():
        return _err_out("No roles configured. Add bearer/JWT roles (roles.yaml or "
                        "import-session) to audit.", reason="no_roles")
    auditor = JwtAuditor(ctx.role_manager)
    report = await auditor.audit()
    findings = report.findings if hasattr(report, "findings") else []
    _append_result(ctx, job, "jwt_audit", "auth", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings),
            "audited_roles": getattr(report, "audited_roles", [])}


async def cmd_oauth(args) -> dict:
    from .deepscan import _discover_oauth_client_id
    from .oauthaudit import OauthAuditor

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    client_id = _discover_oauth_client_id(job)
    auditor = OauthAuditor()
    result = await auditor.run(job_id, job.target, client_id=client_id,
                               timeout=getattr(ctx.settings, "scan_timeout", None))
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "oauth_audit", "auth", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_tls(args) -> dict:
    from .scope_guard import AllowEntry, ScopeError
    from .tlsaudit import LiveTlsProbe, TlsAuditor, TlsScanConfig

    ctx = _build_ctx()

    explicit_url = getattr(args, "url", None)
    if explicit_url:
        scope_token = _pick_scope_token(ctx)
        if not scope_token:
            return _err_out("No VULNSCAN_SCOPE_TOKENS configured.", reason="no_scope_tokens")
        host = ctx.scope_guard._extract_host(explicit_url)
        if _auto_add_to_allowlist(ctx, host):
            _progress(f"Auto-added {host} to allowlist.")
        try:
            ctx.scope_guard.validate(explicit_url, scope_token, actor="tls")
        except ScopeError as exc:
            return _err_out(str(exc), reason="scope_rejected")
        target_host = urlparse(explicit_url).hostname
        if not target_host:
            return _err_out("Could not derive a host from the URL.", reason="no_hosts")
        allow = [AllowEntry(p) for p in ctx.scope_guard.allowed_patterns]
        config = TlsScanConfig(enabled=True, hosts=[target_host], port=443)
        _progress(f"TLS audit on {target_host} (standalone, no prior scan needed) ...")
        result = await TlsAuditor(LiveTlsProbe(), allow).run("adhoc", explicit_url, config)
        findings = result.findings if hasattr(result, "findings") else []
        return {"ok": True, "job_id": None, "findings": len(findings),
                "result": result.model_dump(mode="json") if hasattr(result, "model_dump") else {}}

    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    target_host = urlparse(job.target).hostname
    if not target_host:
        return _err_out("Could not derive a host from the job target.", reason="no_hosts")
    allow = [AllowEntry(p) for p in ctx.scope_guard.allowed_patterns]
    config = TlsScanConfig(enabled=True, hosts=[target_host], port=443)
    result = await TlsAuditor(LiveTlsProbe(), allow).run(job_id, job.target, config)
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "tls_audit", "transport", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings),
            "result": result.model_dump(mode="json") if hasattr(result, "model_dump") else {}}


async def cmd_webinject(args) -> dict:
    from .webinject import WebInjectScanner

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if not getattr(args, "staging", False):
        return _err_out("Active payload scan (SSTI/LFI) — pass --staging to run on an "
                        "authorized target.", reason="needs_staging")
    from .surface import combined_endpoint_map
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface — run a scan with discovery/katana first.",
                        reason="no_surface")
    param_urls = [
        e.examples[0] for e in surface.endpoints
        if e.method.upper() == "GET" and e.examples and (e.params or "?" in e.examples[0])
    ]
    scanner = WebInjectScanner()
    result = await scanner.run(job_id, surface.base_url, param_urls)
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "webinject", "injection", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_takeover(args) -> dict:
    from .scope_guard import ScopeError
    from .subtakeover import SubdomainTakeoverScanner

    ctx = _build_ctx()

    explicit_url = getattr(args, "url", None)
    if explicit_url:
        scope_token = _pick_scope_token(ctx)
        if not scope_token:
            return _err_out("No VULNSCAN_SCOPE_TOKENS configured.", reason="no_scope_tokens")
        host = ctx.scope_guard._extract_host(explicit_url)
        if _auto_add_to_allowlist(ctx, host):
            _progress(f"Auto-added {host} to allowlist.")
        try:
            ctx.scope_guard.validate(explicit_url, scope_token, actor="takeover")
        except ScopeError as exc:
            return _err_out(str(exc), reason="scope_rejected")
        target_host = urlparse(explicit_url).hostname
        _progress(f"Subdomain takeover scan on {target_host} (standalone) ...")
        scanner = SubdomainTakeoverScanner()
        result = await scanner.run("adhoc", explicit_url, subdomains=[target_host] if target_host else [])
        findings = result.findings if hasattr(result, "findings") else []
        return {"ok": True, "job_id": None, "findings": len(findings),
                "results": [f.model_dump(mode="json") for f in findings]}

    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    subdomains = [
        f.host for r in job.results for f in r.findings
        if f.scanner == "subfinder" and f.host
    ]
    scanner = SubdomainTakeoverScanner()
    result = await scanner.run(job_id, job.target, subdomains=subdomains)
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "subtakeover", "takeover", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_default_creds(args) -> dict:
    from .defaultcreds import DefaultCredsScanner
    from .deepscan import _all_hosts_from_job

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if not getattr(args, "staging", False):
        return _err_out("Active login-attempt probe — pass --staging to test default "
                        "credentials on an authorized target.", reason="needs_staging")
    hosts = _all_hosts_from_job(job)
    scanner = DefaultCredsScanner()
    result = await scanner.run(job_id, job.target, hosts=hosts)
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "defaultcreds", "auth", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings)}


async def cmd_massassign(args) -> dict:
    from .deepscan import _detect_profile_update_pair
    from .massassign import MassAssignConfig, MassAssignScanner
    from .surface import combined_endpoint_map

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if not getattr(args, "staging", False):
        return _err_out("Mass-assignment WRITES to the caller's object — pass --staging "
                        "to run on an authorized target.", reason="needs_staging")

    role = getattr(args, "role", None)
    if not role:
        roles = ctx.role_manager.list_roles()
        role = roles[0] if roles else None
    if not role:
        return _err_out("No role available. Use --role or import a session.", reason="no_role")
    if not ctx.role_manager.has_role(role):
        return _err_out(f"Unknown role '{role}'.", reason="unknown_role")

    update_url = getattr(args, "update_url", None)
    profile_url = getattr(args, "profile_url", None)
    if not (update_url and profile_url):
        surface = combined_endpoint_map(ctx.job_manager, job_id, job)
        pair = _detect_profile_update_pair(surface) if surface is not None else None
        if pair is None:
            return _err_out(
                "No self-profile update endpoint detected. Pass --update-url and "
                "--profile-url explicitly.", reason="no_target")
        profile_url, update_url = pair

    target_host = urlparse(job.target).hostname
    for u in (update_url, profile_url):
        if urlparse(u).hostname != target_host:
            return _err_out(f"'{u}' is not on the job target host.", reason="out_of_scope")

    config = MassAssignConfig(
        update_url=update_url, profile_url=profile_url,
        marker_field=getattr(args, "marker_field", None) or "isAdmin",
        active=True, staging=True,
    )
    scanner = MassAssignScanner(ctx.role_manager, config)
    result = await scanner.run(job_id, role)
    findings = result.findings if hasattr(result, "findings") else []
    _append_result(ctx, job, "massassign", "access-control", findings)
    return {"ok": True, "job_id": job_id, "role": role,
            "update_url": update_url, "findings": len(findings)}


async def cmd_graphql(args) -> dict:
    from .deepscan import _detect_graphql_url
    from .graphql_bola import GraphQLBolaAgent
    from .graphql_scan import GraphqlConfig, GraphqlScanner
    from .schema_ingest.models import GraphQLOperation, ProducerConsumerLink
    from .surface import combined_endpoint_map

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    role = getattr(args, "role", "anonymous") or "anonymous"
    if role != "anonymous" and not ctx.role_manager.has_role(role):
        return _err_out(f"Unknown role '{role}'.", reason="unknown_role")

    endpoint = getattr(args, "endpoint", None)
    if not endpoint:
        endpoint = _detect_graphql_url(surface) if surface is not None else None
    if not endpoint:
        endpoint = job.target.rstrip("/") + "/graphql"
    if urlparse(endpoint).hostname != urlparse(job.target).hostname:
        return _err_out("GraphQL endpoint host must match the job target.",
                        reason="out_of_scope")

    staging = bool(getattr(args, "staging", False))
    config = GraphqlConfig(active=staging, staging=staging)
    scanner = GraphqlScanner(ctx.role_manager, config)
    result = await scanner.run(job_id, job.target, endpoint, role)
    findings = list(result.findings if hasattr(result, "findings") else [])
    _append_result(ctx, job, "graphql_scan", "graphql", findings)

    # Cross-principal GraphQL BOLA needs an ingested schema (ops + producer→consumer
    # links) and two distinct principals.
    ops: list[GraphQLOperation] = []
    links: list[ProducerConsumerLink] = []
    if surface is not None:
        ops = getattr(surface, "graphql_operations", None) or []
        links = getattr(surface, "producer_consumer_links", None) or []
    roles = ctx.role_manager.list_roles()
    bola_findings: list = []
    if ops and links and len(roles) >= 2:
        principal_a, principal_b = roles[0], roles[1]
        bola_report = await GraphQLBolaAgent(ctx.role_manager).run(
            job_id, graphql_url=endpoint, operations=ops, links=links,
            principal_a=principal_a, principal_b=principal_b,
        )
        bola_findings = bola_report.findings if hasattr(bola_report, "findings") else []
        _append_result(ctx, job, "graphql_bola", "access-control", bola_findings)

    return {"ok": True, "job_id": job_id, "endpoint": endpoint,
            "findings": len(findings) + len(bola_findings)}


async def cmd_param_discover(args) -> dict:
    import time as _time

    from .auth import AuthError
    from .paramminer import ParamMiner, classify
    from .paramminer.models import EndpointParams
    from .surface import combined_endpoint_map

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    role = getattr(args, "role", None)
    if role is not None and not ctx.role_manager.has_role(role):
        return _err_out(f"Unknown role '{role}'.", reason="unknown_role")
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface. Run discovery/katana/jsrecon first.",
                        reason="no_surface")

    headers: dict[str, str] = {}
    if role is not None:
        try:
            session = await ctx.role_manager.get_session(role)
        except AuthError as exc:
            return _err_out(f"Auth failed for '{role}': {exc}", reason="auth_failed")
        headers = dict(session.headers)
        if session.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())

    miner = ParamMiner(ctx.settings.paramminer_config())
    deadline = _time.monotonic() + ctx.settings.paramminer_total_timeout
    get_urls = [
        e.examples[0] for e in surface.endpoints
        if e.method.upper() == "GET" and e.examples
    ][: ctx.settings.paramminer_max_endpoints]

    results: list = []
    for url in get_urls:
        if _time.monotonic() >= deadline:
            break
        try:
            params = await miner.mine(url, headers=headers, deadline=deadline)
        except Exception:  # never let one endpoint break the run
            continue
        if not params:
            continue
        results.append(EndpointParams(url=url, discovered=params, interesting=classify(params)))

    return {
        "ok": True,
        "job_id": job_id,
        "endpoints_mined": len(get_urls),
        "with_params": len(results),
        "results": [r.model_dump(mode="json") for r in results],
    }


async def cmd_service_exposure(args) -> dict:
    from .scope_guard import AllowEntry
    from .service_exposure import LiveServiceTransport, NetworkScanConfig, ServiceExposureChecker
    from .service_exposure.models import DEFAULT_PORTS

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    # Candidate hosts: the target plus any discovered hostnames, but only ever
    # probe hosts that are in the project allowlist (network scanning is noisy
    # and scope-sensitive).
    allow = [AllowEntry(p) for p in ctx.scope_guard.allowed_patterns]
    em = ctx.job_manager.get_endpoint_map(job_id)
    candidates = {
        urlparse(ep.examples[0]).hostname
        for ep in (em.endpoints if em else []) if ep.examples
    }
    candidates.add(urlparse(job.target).hostname)
    hosts = sorted(h for h in candidates if h and any(e.matches(h) for e in allow))
    if not hosts:
        return _err_out("No allowlisted hosts to scan (derived from target/surface).",
                        reason="no_hosts")

    config = NetworkScanConfig(enabled=True, hosts=hosts, ports=list(DEFAULT_PORTS))
    checker = ServiceExposureChecker(LiveServiceTransport(), allow)
    result = await checker.run(job_id, job.target, config)
    return {"ok": True, "job_id": job_id,
            "result": result.model_dump(mode="json") if hasattr(result, "model_dump") else {}}


async def cmd_ratelimit(args) -> dict:
    """Detect sensitive endpoints (login/OTP/promo) with no brute-force throttle.

    Two modes:
      * ``--url URL``  — point the detector straight at a manually-found endpoint
        (e.g. a dev-mirror login that auto-discovery never reached). No prior scan
        needed; scope is validated against the allowlist.
      * ``[job_id]``   — select sensitive endpoints from a finished job's surface.
    """
    from .ratelimit import RateLimitTarget, ratelimit_targets, scan_rate_limits
    from .ratelimit.engine import _classify
    from .scope_guard import ScopeError

    ctx = _build_ctx()

    if not getattr(args, "staging", False):
        return _err_out("Active brute-force probe (sends a request burst) — pass "
                        "--staging to run on an authorized target.", reason="needs_staging")

    attempts = int(getattr(args, "attempts", None) or 0) or None
    explicit_url = getattr(args, "url", None)
    job = None
    job_id = ""

    if explicit_url:
        scope_token = _pick_scope_token(ctx)
        if not scope_token:
            return _err_out("No VULNSCAN_SCOPE_TOKENS configured.", reason="no_scope_tokens")
        host = ctx.scope_guard._extract_host(explicit_url)
        if _auto_add_to_allowlist(ctx, host):
            _progress(f"Auto-added {host} to allowlist.")
        try:
            ctx.scope_guard.validate(explicit_url, scope_token, actor="ratelimit")
        except ScopeError as exc:
            return _err_out(str(exc), reason="scope_rejected")

        cls = _classify(urlparse(explicit_url).path)
        if cls is not None:
            category, severity, cvss = cls
        else:
            from .models import Severity
            category, severity, cvss = "login", Severity.MEDIUM, 6.5
        targets = [RateLimitTarget(url=explicit_url, category=category,
                                   severity=severity, cvss=cvss)]
        base_url = explicit_url
        jid = getattr(args, "job_id", None)
        if jid:
            job = _restore_job_into_manager(ctx, jid)
            job_id = jid if job is not None else ""
    else:
        job_id = _require_job_id(args, ctx)
        if isinstance(job_id, dict):
            return job_id
        job = _restore_job_into_manager(ctx, job_id)
        if job is None:
            return _err_out(f"Job '{job_id}' not found.", reason="not_found")
        from .surface import combined_endpoint_map
        surface = combined_endpoint_map(ctx.job_manager, job_id, job)
        if surface is None:
            return _err_out("No attack surface — run a scan with discovery/katana "
                            "first, or pass --url to target an endpoint directly.",
                            reason="no_surface")
        targets = ratelimit_targets(surface)
        base_url = surface.base_url
        if not targets:
            return {"ok": True, "job_id": job_id, "findings": 0,
                    "note": "No login/OTP/promo endpoints found in surface."}

    kwargs = {"job_id": job_id}
    if attempts:
        kwargs["attempts"] = attempts
    _progress(f"Rate-limit probe on {len(targets)} sensitive endpoint(s) ...")
    findings, stats = await scan_rate_limits(base_url, targets, **kwargs)
    if job is not None:
        _append_result(ctx, job, "ratelimit", "broken-auth", findings)
    return {
        "ok": True,
        "job_id": job_id or None,
        "findings": len(findings),
        "stats": stats,
        "results": [f.model_dump(mode="json") for f in findings],
    }


async def cmd_security_headers(args) -> dict:
    """Audit HSTS/CSP/X-Frame-Options/... on a host (missing headers recur in most reports)."""
    from .deepscan import _stage_security_headers

    ctx = _build_ctx()
    job, job_id, em, err = await _resolve_host_stage_ctx(args, ctx, "security-headers")
    if err is not None:
        return err
    findings, stats = await _stage_security_headers(job, em)
    if job_id:
        _append_result(ctx, job, "security_headers", "misconfiguration", findings)
    return {"ok": True, "job_id": job_id or None, "findings": len(findings),
            "stats": stats, "results": [f.model_dump(mode="json") for f in findings]}


async def cmd_admin_discovery(args) -> dict:
    """Brute a custom-admin-path corpus and classify what answers (open panels, dev mirrors)."""
    from .deepscan import _admin_panel_discovery

    ctx = _build_ctx()
    job, job_id, em, err = await _resolve_host_stage_ctx(args, ctx, "admin-discovery")
    if err is not None:
        return err
    findings, stats, _eps = await _admin_panel_discovery(job, em)
    if job_id:
        _append_result(ctx, job, "admin_discovery", "exposure", findings)
    return {"ok": True, "job_id": job_id or None, "findings": len(findings),
            "stats": stats, "results": [f.model_dump(mode="json") for f in findings]}


async def cmd_user_enum(args) -> dict:
    """Detect login endpoints that reveal whether an account exists (differential)."""
    from .userenum import scan_user_enum, userenum_targets

    ctx = _build_ctx()
    job, job_id, em, err = await _resolve_host_stage_ctx(args, ctx, "user-enum")
    if err is not None:
        return err

    explicit = getattr(args, "url", None)
    if explicit:
        urls = [explicit]
    else:
        urls = userenum_targets(em)
        if not urls:
            return {"ok": True, "job_id": job_id, "findings": 0,
                    "note": "No login endpoints found in surface."}
    target_host = urlparse(job.target).hostname or ""
    findings, stats = await scan_user_enum(
        job.target, urls, target_host=target_host, job_id=job_id)
    if job_id:
        _append_result(ctx, job, "userenum", "broken-auth", findings)
    return {"ok": True, "job_id": job_id or None, "findings": len(findings),
            "stats": stats, "results": [f.model_dump(mode="json") for f in findings]}


async def cmd_webhook_audit(args) -> dict:
    """Payment/notification webhooks that skip HMAC-signature validation (ACTIVE)."""
    from .deepscan import _stage_webhook_audit
    from .surface import combined_endpoint_map

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")
    if not getattr(args, "staging", False):
        return _err_out("Active POST probe (sends structured webhook payloads) — pass "
                        "--staging to run on an authorized target.", reason="needs_staging")
    surface = combined_endpoint_map(ctx.job_manager, job_id, job)
    if surface is None:
        return _err_out("No attack surface — run a scan with discovery/katana first.",
                        reason="no_surface")
    findings, stats = await _stage_webhook_audit(job, surface)
    _append_result(ctx, job, "webhook_audit", "access-control", findings)
    return {"ok": True, "job_id": job_id, "findings": len(findings),
            "stats": stats, "results": [f.model_dump(mode="json") for f in findings]}


async def cmd_verify(args) -> dict:
    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    findings = job.all_findings()
    ac_report = ctx.job_manager.get_access_control_report(job_id)
    ac_findings = ac_report.findings if ac_report else []
    _progress(f"Verifying {len(findings)} findings ...")
    report = await ctx.verifier.verify(
        job_id, job.target, findings, ac_findings,
        timeout=getattr(ctx.settings, "scan_timeout", None),
    )
    ctx.job_manager.set_verification_report(job_id, report)
    return {
        "ok": True,
        "job_id": job_id,
        "confirmed": len(report.confirmed) if hasattr(report, "confirmed") else 0,
        "potential": len(report.potential) if hasattr(report, "potential") else 0,
        "false_positives": len(report.false_positives) if hasattr(report, "false_positives") else 0,
        "report": report.model_dump(mode="json") if hasattr(report, "model_dump") else {},
    }

