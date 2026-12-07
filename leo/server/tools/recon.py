"""Recon & coverage MCP tools: read the discovered surface (endpoint map, JS recon, attack surface, anomalies) and drive coverage (param discovery, mark_tested, probe log)."""

from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse


from ...auth import AuthError
from ...engagement import scope_key_from_tokens
from ... import job_store as _job_store
from ...models import Finding, JobStatus, OracleType, ProbeResult, Severity
from ...paramminer import classify
from ...paramminer.models import EndpointParams, ParamMinerResult
from ...surface import combined_endpoint_map

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.recon")

__all__ = [
    'get_endpoint_map',
    'get_js_recon',
    'get_attack_surface',
    'observe_anomalies',
    'run_param_discovery',
    'mark_tested',
    'get_probe_log',
    'get_engagement_memory',
    'get_target_knowledge_graph',
    'should_retest',
    'invalidate_probe_memory',
]


@mcp.tool()
def get_endpoint_map(job_id: str) -> dict:
    """Return the endpoint map built by a job's discovery crawl.

    Requires the job to have included ``"discovery"`` in its scanners. The map
    lists every discovered endpoint with its normalized path template, method,
    parameters, and which roles reached it (accessible / forbidden / not-found).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    endpoint_map = job_manager.get_endpoint_map(job_id)
    if endpoint_map is None:
        if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
            return _err(
                f"Job is {job.status.value}; endpoint map not ready.",
                reason="not_ready",
                status=job.status.value,
                progress=job.progress,
            )
        return _err(
            "No endpoint map for this job. Include 'discovery' in the scanners "
            "passed to start_scan.",
            reason="no_map",
        )
    return {"ok": True, **endpoint_map.model_dump(mode="json")}
@mcp.tool()
def get_js_recon(job_id: str) -> dict:
    """Return the JS-bundle recon result for a job (routes + masked secrets).

    Requires the job to have run the ``"jsrecon"`` engine. Surfaces the real API
    surface recovered from the SPA's JavaScript and any secrets shipped to the
    client (values are masked, never the full secret).

    FOLLOW-UP OPTIONS — rank these, then execute only the highest-value one in a
    later interaction batch:

    1. **self_doc_endpoints** found (enumerate/swagger/openapi/graphql) →
       consider one focused ``probe_as`` call first.
       This is the highest-ROI action in the entire recon phase.

    2. **api_methods** extracted → these are the reverse-engineered API contract.
       Each method has: endpoint, argument schema, content_type, auth_mechanism.
       - If content_type="multipart" → use probe_as(fmt="multipart")
       - If auth_mechanism is null → endpoint may work without auth
       - Arguments dict shows EXACT field names the server expects

    3. **secrets** found → choose one evidence-backed replay target; do not spray
       every login and endpoint in the same response

    4. **source_maps** found → call get_attack_surface in a later batch, then rank
       the recovered internal paths

    5. **api_paths** extracted → run_bola_scan on all id-parameterized paths

    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    rec = job_manager.get_js_recon(job_id)
    if rec is None:
        if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
            return _err(f"Job is {job.status.value}; JS recon not ready.", reason="not_ready")
        return _err(
            "No JS-recon result for this job. Include 'jsrecon' in the scanners "
            "passed to start_scan.",
            reason="no_jsrecon",
        )
    return {"ok": True, **rec.model_dump(mode="json")}
@mcp.tool()
def get_attack_surface(job_id: str, max_endpoints: int = 80, max_findings: int = 40) -> dict:
    """The whole battlefield in ONE call — everything the operator needs to hunt.

    Instead of stitching get_endpoint_map + get_js_recon + get_scan_results, this
    hands you a single consolidated view: every discovered endpoint (method / path /
    params / example), all hosts + origin IPs, client-shipped secrets (masked, with
    live-validation verdict), open datastores / admin panels, the finding tally +
    the crit/high list, and the configured roles + planted canaries — plus a hint of
    which primitive to drive each with (probe_as / run_race_condition / import_session).

    Read it once and you know the full surface: which id-taking endpoints to walk for
    IDOR, which secrets to validate, which exposed services to connect to directly,
    and which crits are already confirmed.

    OPERATOR CHAIN — execute these immediately based on what you see:
    - origin_ip found → ALL subsequent probes use it + Host: header; run full_scan(origin_ip, deep=True); every prior 403 may now 200
    - admin panel exposed → probe_as(role="anonymous") on it; try default creds; run run_default_creds
    - secrets in JS → spray login + admin + Bearer on every endpoint; cross-service pivot (SSH/DB/Grafana)
    - infra subdomain (*.internal/*.svc) → scan_microservice_surface immediately; GET /health /metrics /env /config no auth
    - BOLA finding → immediately run_bola_scan for write escalation; try id=1 (admin object)
    - after reading: call observe_anomalies for raw signals YOU reason from
    """
    from ...deepscan import _all_hosts_from_job
    from ...subdomain_recon import unscanned_discovered_hosts

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    findings = list(job.all_findings())
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
    hot = sorted(
        [f for f in findings if f.severity.rank >= Severity.HIGH.rank],
        key=lambda f: f.severity.rank, reverse=True,
    )[:max_findings]
    # Static-fp-preflight (no network): flag likely-FP crits + a trust-tiered tally so the
    # operator never trusts a shaky headline count. Diagnostic — severity is unchanged.
    from ...correlation import fp_preflight as _fp_preflight, crit_trust_tally as _crit_trust_tally
    _crit_trust = _crit_trust_tally(findings)

    em = combined_endpoint_map(job_manager, job_id, job)
    endpoints = []
    id_taking = 0
    source_tally: dict[str, int] = {}
    source_observation_tally: dict[str, int] = {}
    if em is not None:
        for e in em.endpoints:
            sources = {ob.source for ob in e.observations if ob.source and ob.source != "unknown"}
            if not sources:
                sources = {e.source or "crawler"}
            # Keep the legacy one-source summary count and expose lossless per-source
            # membership separately. Endpoint payloads below always include all sources.
            summary_source = e.source or sorted(sources)[0]
            source_tally[summary_source] = source_tally.get(summary_source, 0) + 1
            for src in sources:
                source_observation_tally[src] = source_observation_tally.get(src, 0) + 1
        for e in em.endpoints[:max_endpoints]:
            params = [p.name for p in e.params]
            has_id = any(("id" in p.lower() or p.lower() in ("uuid", "key")) for p in params)
            id_taking += bool(has_id)
            sources = sorted({ob.source for ob in e.observations if ob.source and ob.source != "unknown"})
            if not sources:
                sources = [e.source or "crawler"]
            route_types = sorted({ob.route_type for ob in e.observations if ob.route_type != "unknown"})
            endpoints.append({
                "method": e.method, "path": e.path_template, "params": params,
                "parameter_details": [p.model_dump(mode="json") for p in e.params],
                "example": e.examples[0] if e.examples else None,
                "contracts": [contract.model_dump(mode="json") for contract in e.contracts],
                "origin": {"scheme": e.scheme, "host": e.host, "effective_port": e.effective_port},
                "id_taking": has_id,
                "source": e.source or sources[0],
                "sources": sources,
                "route_types": route_types or ["unknown"],
                "observations": [ob.model_dump(mode="json") for ob in e.observations],
                "observed": getattr(e, "observed", False),
            })

    rec = job_manager.get_js_recon(job_id)
    secrets = []
    if rec is not None:
        for s in rec.secrets:
            secrets.append({
                "type": s.type, "masked": s.masked, "severity": s.severity.value,
                "location": s.location, "validated": getattr(s, "validated", False),
                "live": getattr(s, "live", None), "public_by_design": s.public_by_design,
            })

    _EXPOSED_CATS = {"infra-exposure", "exposure", "cloud-misconfiguration"}
    exposed = [
        {"name": f.name, "endpoint": f.endpoint, "severity": f.severity.value}
        for f in findings
        if f.scanner in ("service_exposure", "exposure") or f.category in _EXPOSED_CATS
    ][:max_findings]

    hosts = sorted(h for h in _all_hosts_from_job(job) if h)
    unscanned_hosts = unscanned_discovered_hosts(job, _deep_summaries.get(job.job_id))
    roles = role_manager.list_roles()
    canaries = role_manager.canaries()

    live_secrets = [s for s in secrets if s["live"]]

    # --- CDN subdomains (media/download/assets — often serve content without auth) ---
    cdn_indicators = ("video", "download", "media", "static", "assets", "cdn",
                      "files", "storage", "images", "img", "uploads")
    base_hostname = urlparse(job.target).hostname or ""
    cdn_subdomains = [h for h in hosts
                      if h != base_hostname
                      and any(c in h.lower() for c in cdn_indicators)]

    # --- source maps found in findings ---
    sourcemap_urls = [
        f.endpoint for f in findings
        if "source-map" in " ".join(f.tags) or "sourcemap" in (f.scanner or "")
    ]
    api_paths_extracted = sum(
        int((f.raw or {}).get("api_paths_extracted", 0)) for f in findings if f.raw
    )

    # --- WAF bypass origin IP (from SPF/origin findings) ---
    origin_ip = next(
        (f.raw["origin_ip"] for f in findings if f.raw and f.raw.get("origin_ip")), None
    )

    # --- categorize endpoints for attacker reasoning ---
    _admin_kw = ("/admin", "/panel", "/dashboard", "/horizon", "/sidekiq",
                 "/manage", "/django-admin", "/wp-admin", "/phpmyadmin")
    _pay_kw = ("/pay", "/order", "/checkout", "/billing", "/webhook",
               "/receipt", "/cart", "/invoice", "/transaction")
    _auth_kw = ("/login", "/auth", "/token", "/oauth", "/signup",
                "/register", "/invite", "/reset", "/onboarding")

    admin_eps = [e["example"] for e in endpoints
                 if e.get("example") and any(k in (e.get("path") or "").lower() for k in _admin_kw)]
    payment_eps = [e["example"] for e in endpoints
                   if e.get("example") and any(k in (e.get("path") or "").lower() for k in _pay_kw)]
    auth_eps = [e["example"] for e in endpoints
                if e.get("example") and any(k in (e.get("path") or "").lower() for k in _auth_kw)]

    # --- ranked attack vectors (deterministic heuristics — YOU reason, MCP supplies data) ---
    attack_vectors = []
    if cdn_subdomains:
        attack_vectors.append({
            "priority": "critical",
            "vector": "CDN without auth",
            "rationale": f"CDN subdomains found: {cdn_subdomains[:3]}. "
                         "Media CDNs typically serve files with no session cookie.",
            "probe": f"GET https://{cdn_subdomains[0]}/<path> — no cookies, expect 200",
            "next": "Fetch a known resource path directly from CDN without any auth",
        })
    if sourcemap_urls:
        attack_vectors.append({
            "priority": "critical",
            "vector": "Source map → all internal API routes exposed",
            "rationale": f"Source map at {sourcemap_urls[0]!r} — "
                         f"{api_paths_extracted} API paths extracted.",
            "probe": "GET /api/admin/* — no auth headers, expect non-401/403",
            "next": "Download .map, extract all /api/* paths, test each without auth",
        })
    if live_secrets:
        attack_vectors.append({
            "priority": "critical",
            "vector": "Live credentials in JS → cross-service pivot",
            "rationale": f"{len(live_secrets)} validated live secret(s): "
                         f"{[s['type'] for s in live_secrets[:3]]}",
            "probe": "Try each secret on: admin login, /api/auth, SSH:22, DB:5432/3306",
            "next": "Cross-service: try creds on every login surface and infra port",
        })
    if origin_ip:
        attack_vectors.append({
            "priority": "high",
            "vector": "WAF bypass via origin IP in SPF",
            "rationale": f"Origin IP {origin_ip} exposed — bypasses DDoS-Guard/Cloudflare.",
            "probe": f"curl -k https://{origin_ip}/ -H 'Host: {base_hostname}'",
            "next": "Route ALL probes through origin IP — WAF rate-limit no longer applies",
        })
    if admin_eps:
        attack_vectors.append({
            "priority": "high",
            "vector": "Admin panel — test without auth",
            "rationale": f"Admin endpoints: {admin_eps[:3]}",
            "probe": f"GET {admin_eps[0]} — no cookie, no auth header, check for 200",
            "next": "Test admin paths without session; try default creds if login form appears",
        })
    if auth_eps:
        attack_vectors.append({
            "priority": "high",
            "vector": "Registration without email verification",
            "rationale": f"Auth/registration endpoints: {auth_eps[:2]}",
            "probe": f"POST {auth_eps[0]} — fake email, submit, check if account is active",
            "next": "Register, skip email step, try to log in immediately",
        })
    if payment_eps:
        attack_vectors.append({
            "priority": "high",
            "vector": "Payment webhook — POST without HMAC signature",
            "rationale": f"Payment endpoints: {payment_eps[:2]}",
            "probe": f"POST {payment_eps[0]} with minimal JSON — no X-Signature header",
            "next": "Try Sber/YKassa/Stripe payload format without signature header",
        })
    if id_taking:
        attack_vectors.append({
            "priority": "high",
            "vector": f"BOLA — {id_taking} ID-taking endpoints",
            "rationale": f"{id_taking} endpoint(s) with id/uuid params found.",
            "probe": "GET /api/v1/resource/2 authenticated as user#1 — cross-user data?",
            "next": "import_session two accounts, use probe_as, canary hit = confirmed IDOR",
        })

    _prank = {"critical": 0, "high": 1, "medium": 2}
    attack_vectors.sort(key=lambda v: _prank.get(v["priority"], 2))

    hints = []
    if id_taking:
        hints.append(f"{id_taking} id-taking endpoint(s) — walk with probe_as across "
                     "roles; a cross-account canary hit = decisive BOLA.")
    if live_secrets:
        hints.append(f"{len(live_secrets)} LIVE validated secret(s) — pivot with them now.")
    elif secrets:
        hints.append(f"{len(secrets)} client secret(s) — validate/use via probe_as.")
    if exposed:
        hints.append(f"{len(exposed)} exposed service/panel(s) — connect directly.")
    if len(roles) < 2:
        hints.append("<2 roles — import_session two canaried sessions for horizontal IDOR.")

    # --- API client reverse-engineering (from jsrecon) ---
    api_methods_out = []
    self_doc_out = []
    if rec is not None:
        for m in getattr(rec, "api_methods", []):
            api_methods_out.append(m.model_dump(mode="json"))
        for e in getattr(rec, "self_doc_endpoints", []):
            self_doc_out.append(e.model_dump(mode="json"))
        if self_doc_out:
            attack_vectors.insert(0, {
                "priority": "critical",
                "vector": "Self-documenting API — full endpoint catalog exposed",
                "rationale": (
                    f"{len(self_doc_out)} self-documenting endpoint(s) found in JS: "
                    f"{[e['url'] for e in self_doc_out[:3]]}. "
                    "Call these FIRST — they return the entire API surface."
                ),
                "probe": f"POST {self_doc_out[0]['url']} — no auth, expect full endpoint list",
                "next": "Fetch the catalog, then probe every returned endpoint without auth",
            })
        if api_methods_out:
            multipart_count = sum(1 for m in api_methods_out if m.get("content_type") == "multipart")
            no_auth = [m for m in api_methods_out if not m.get("auth_mechanism")]
            hints.insert(0,
                f"{len(api_methods_out)} API methods reverse-engineered from JS"
                + (f" ({multipart_count} use multipart — pass fmt='multipart' to probe_as)" if multipart_count else "")
                + (f". {len(no_auth)} have no visible auth mechanism" if no_auth else "")
                + "."
            )

    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "crit_trust": _crit_trust,
        "hot_findings": [
            {"severity": f.severity.value, "name": f.name, "endpoint": f.endpoint,
             "scanner": f.scanner,
             **({"likely_fp": _fp} if (_fp := _fp_preflight(f)) else {})}
            for f in hot
        ],
        "endpoints": endpoints,
        "endpoint_count": len(em.endpoints) if em is not None else 0,
        "endpoint_sources": source_tally,
        "endpoint_source_observations": source_observation_tally,
        "secrets": secrets,
        "exposed_services": exposed,
        "hosts": hosts,
        "unscanned_discovered_hosts": {
            "count": len(unscanned_hosts),
            "hosts": unscanned_hosts[:40],
            "note": (
                "Leaked hosts/IPs with NO deep pass yet — re-sweep EACH: full_scan(host, deep=True) + "
                "run_service_exposure + sweep_debug_endpoints + run_bola_scan. The crit is usually on a "
                "sibling host that was in your OWN output (POSTMORTEM A4). Non-empty = work remaining."
                if unscanned_hosts else "every discovered host has had a deep pass"
            ),
        },
        "roles": roles,
        "behind_login": (
            "UNTESTED (no live identity) — no authenticated session is loaded (auto_provision minted "
            f"nothing / none imported), yet {id_taking} id-taking endpoint(s) sit behind login. The "
            "highest-volume crit class (mass BOLA/IDOR/BFLA) is NOT tested — this surface is UNTESTED, "
            "not clean. Get a session (full_scan auto_provision / auth-bypass / import_session with 2 "
            "accounts) before concluding anything about behind-login."
            if not roles else f"{len(roles)} identity(ies) loaded: {roles}"
        ),
        "canaries": canaries,
        # --- hacker surface ---
        "cdn_subdomains": cdn_subdomains,
        "source_maps": {
            "found": len(sourcemap_urls),
            "urls": sourcemap_urls,
            "api_paths_extracted": api_paths_extracted,
        },
        "waf_bypass_ip": origin_ip,
        "high_value_endpoints": {
            "admin": admin_eps[:10],
            "payment": payment_eps[:10],
            "auth_registration": auth_eps[:10],
        },
        "api_methods": api_methods_out[:30],
        "self_doc_endpoints": self_doc_out,
        "attack_vectors": attack_vectors,
        "hints": hints,
    }
@mcp.tool()
async def observe_anomalies(job_id: str) -> dict:
    """Raw anomaly detector — returns FACTS, not hypotheses. YOU decide what to attack.

    Anomaly = deviation from norm. Where dev messed up. Where the crits live.
    This tool DOES NOT tell you what to attack — it shows you what's WEIRD about
    this specific target. You (Claude) reason from anomalies to attack chains.

    Categories detected:
    - HTTP layer: headers, cookies, methods, CORS, redirects
    - API surface: version mismatches, auth boundary gaps, hidden endpoints
    - Data layer: verbose errors, response field bloat, backup files
    - Config layer: debug flags, staging leaks, feature flags
    - JS layer: dev-only imports, feature flag names, forgotten routes
    - Behavior: timing differences, method fallbacks

    Every anomaly includes: what was observed, why it's abnormal, and where to look.
    """
    import httpx as _httpx
    import asyncio as _aio
    import re as _re
    import uuid as _uuid
    from ...admin_recon import is_catchall_shell

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    target = job.target.rstrip("/")
    em = job_manager.get_endpoint_map(job_id)
    rec = job_manager.get_js_recon(job_id)
    findings_all = list(job.all_findings())

    anomalies: list[dict] = []

    def _anom(category: str, observation: str, why_abnormal: str, where_to_look: str = "") -> None:
        anomalies.append({
            "category": category,
            "observed": observation,
            "why_abnormal": why_abnormal,
            "where_to_look": where_to_look,
        })

    # =========================================================
    # LAYER 1: HTTP protocol anomalies (from home page + probes)
    # =========================================================
    home_resp = None
    async with _httpx.AsyncClient(follow_redirects=False, timeout=8.0, verify=False) as client:  # noqa: S501
        try:
            home_resp = await client.get(target, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=8.0)
        except Exception:
            logger.debug("suppressed exception", exc_info=True)

        if home_resp:
            hdrs = {k.lower(): v for k, v in home_resp.headers.items()}
            set_cookies = home_resp.headers.get_list("set-cookie") if hasattr(home_resp.headers, 'get_list') else [home_resp.headers.get("set-cookie", "")]

            # Cookie security flags
            for c in set_cookies:
                if not c:
                    continue
                c_l = c.lower()
                cookie_name = c.split("=", 1)[0] if "=" in c else c
                session_like = any(k in c_l for k in ("session", "token", "auth", "sid", "jwt"))
                if session_like:
                    missing = []
                    if "httponly" not in c_l:
                        missing.append("HttpOnly")
                    if "secure" not in c_l:
                        missing.append("Secure")
                    if "samesite" not in c_l:
                        missing.append("SameSite")
                    if missing:
                        _anom("cookie",
                              f"Session-like cookie '{cookie_name}' missing flags: {missing}",
                              "Missing HttpOnly = XSS can steal it → ATO. Missing Secure = MITM leak.",
                              f"XSS anywhere on {urlparse(target).hostname} → session hijack")

            # Environment leak headers
            env_leak_hdrs = ("x-env", "x-environment", "x-server-name", "x-debug", "x-powered-by",
                             "x-served-by", "x-backend-server", "x-app-server", "x-rails-env",
                             "x-app-env", "x-node-env", "x-version", "x-build")
            for h in env_leak_hdrs:
                if h in hdrs:
                    val = hdrs[h]
                    is_dev = any(w in val.lower() for w in ("dev", "stag", "test", "debug", "local"))
                    _anom("headers",
                          f"Response header {h}: {val}",
                          "Dev leaked environment info. If 'staging/dev' → parallel env exists with less protection." if is_dev else "Reveals backend stack — pivot to stack-specific attacks.",
                          "curl to detect other environments with same pattern")

            # CORS misconfig
            acao = hdrs.get("access-control-allow-origin", "")
            acac = hdrs.get("access-control-allow-credentials", "")
            if acao == "*" and acac.lower() == "true":
                _anom("cors",
                      "CORS: Allow-Origin=* with Allow-Credentials=true (invalid but sometimes works)",
                      "If server actually returns this combo, any origin can read authenticated responses.",
                      "Test with Origin: attacker.com → check if credentials still sent")
            elif acao and acao != "*" and "http" in acao:
                # Reflected origin?
                try:
                    r2 = await client.get(target, headers={"Origin": "https://evil.xtest.io", "User-Agent": "Mozilla/5.0"}, timeout=5.0)
                    r2_acao = r2.headers.get("access-control-allow-origin", "")
                    if "evil.xtest.io" in r2_acao:
                        _anom("cors",
                              f"CORS reflects arbitrary Origin: sent 'https://evil.xtest.io' → got '{r2_acao}'",
                              "Origin echoed back = any site can make authed requests as user.",
                              "PoC: HTML page that fetches user data cross-origin")
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)

            # HSTS missing on HTTPS
            if target.startswith("https") and "strict-transport-security" not in hdrs:
                _anom("headers", "HSTS header missing", "MITM downgrade attack possible on HTTPS site", "SSL strip on user network")

            # Server disclosure
            server = hdrs.get("server", "")
            if server and any(v in server for v in ("/", " ")):
                _anom("headers", f"Server header exposes version: {server}",
                      "Version = known CVE lookup. Old nginx/Apache/IIS → RCE candidates.",
                      f"Search CVE for exact version: {server}")

            # HTTP method fallback — probe OPTIONS
            try:
                opts_resp = await client.request("OPTIONS", target, headers={"User-Agent": "Mozilla/5.0"}, timeout=5.0)
                allow = opts_resp.headers.get("allow") or opts_resp.headers.get("access-control-allow-methods", "")
                if allow and any(m in allow.upper() for m in ("TRACE", "PROPFIND", "PROPPATCH", "MKCOL")):
                    _anom("methods", f"Server allows dangerous methods: {allow}",
                          "TRACE = XST, PROPFIND = WebDAV enabled → file upload, MKCOL = create directories",
                          f"Try: TRACE {target} — if 200 → XST XSS")
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

            # TRACE method direct test
            try:
                tr = await client.request("TRACE", target, headers={"User-Agent": "Mozilla/5.0", "X-Custom": "test"}, timeout=5.0)
                if tr.status_code == 200 and "X-Custom" in tr.text:
                    _anom("methods", "TRACE method returns request echoed back",
                          "Cross-Site Tracing (XST) — steal HttpOnly cookies via reflected TRACE",
                          "XSS + TRACE = HttpOnly cookie theft")
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

            # Verbose error page
            body_lower = home_resp.text[:5000].lower()
            error_signals = {
                "django": ("traceback (most recent call last)", "django.db", "django.core"),
                "rails": ("actionview::template::error", "ruby version", "gems"),
                "laravel": ("whoops\\", "vendor/laravel/", "illuminate\\"),
                "spring": ("java.lang.", "at org.springframework", "nested exception"),
                "flask": ("werkzeug debugger", "traceback", "flask.app"),
                "express": ("cannot get /", "at object.", "at layer.handle"),
                "aspnet": ("system.web.", "an unhandled exception", "runtime error"),
            }
            for framework, signals in error_signals.items():
                if any(s in body_lower for s in signals):
                    _anom("errors", f"{framework} debug/error page detected in production",
                          "Debug mode ON in production = full stack trace, DB queries, sometimes secrets",
                          f"Trigger error: GET {target}/api/nonexistent-xyz-123 → check response for env leaks")
                    break

    # =========================================================
    # LAYER 2: API surface anomalies
    # =========================================================
    endpoints = em.endpoints if em else []
    paths = [e.path_template for e in endpoints]

    # Version divergence — /v2/x with auth, /v1/x maybe not
    version_paths: dict[str, list[str]] = {}
    for p in paths:
        m = _re.match(r"^(/[^/]+)?/(v\d+|api/v\d+)(/.*)?$", p)
        if m:
            suffix = m.group(3) or "/"
            key = m.group(1) or ""
            version_paths.setdefault(key + suffix, []).append(p)

    for endpoint_key, versions in version_paths.items():
        if len(set(versions)) > 1:
            _anom("api_versions", f"Same endpoint exists in multiple API versions: {versions}",
                  "Old versions kept for backwards compat often skip new auth middleware",
                  "Test oldest version without auth — if 200 while newest is 401 → auth bypass")

    # Singular/plural boundary — /users vs /user, /orders vs /order
    for p in paths:
        p_lower = p.lower()
        if p_lower.endswith("s") or "/s/" in p_lower:
            singular = p_lower.rstrip("s")
            if singular not in [x.lower() for x in paths] and any(x.lower().startswith(singular) for x in paths):
                pass  # normal
        # Find pairs where singular/plural coexist
    plurals = {p.lower().rstrip("s"): p for p in paths if p.endswith("s")}
    singulars = {p.lower(): p for p in paths if not p.endswith("s")}
    for stem, plural_p in plurals.items():
        if stem in singulars:
            _anom("api_boundary",
                  f"Both singular and plural exist: {singulars[stem]} vs {plural_p}",
                  "Devs often protect the plural (list) endpoint but forget the singular (item) — or vice versa",
                  f"Test auth on both: probe_as anonymous {singulars[stem]} vs {plural_p}")

    # Admin/internal paths — worth flagging even if 401'd
    _sensitive_kw = ("/admin", "/internal", "/manage", "/panel", "/dashboard", "/backstage",
                     "/console", "/staff", "/moderator", "/root")
    sensitive_eps = [p for p in paths if any(k in p.lower() for k in _sensitive_kw)]
    if sensitive_eps:
        _anom("api_surface",
              f"Sensitive-named endpoints exist: {sensitive_eps[:5]}",
              "Named admin/internal endpoints often protected only by 'nobody knows the URL' assumption",
              "Test each with: no auth, common bypass headers, path variants (case, trailing /)")

    # =========================================================
    # LAYER 3: JS layer anomalies (from js_recon)
    # =========================================================
    if rec:
        # Live secrets in JS
        live_secrets = [s for s in rec.secrets if getattr(s, "live", None)]
        if live_secrets:
            _anom("js_secrets",
                  f"{len(live_secrets)} VALIDATED live secret(s) in JS bundle: {[s.type for s in live_secrets[:3]]}",
                  "Dev thought 'read-only key is safe in frontend' — usually has more permissions than expected",
                  "Try each key on: admin API, adjacent services, infra ports (Grafana/Redis/etc)")

        # Sourcemap = free internal architecture
        sourcemap_files = []
        for s in rec.secrets:
            tags = " ".join(getattr(s, "tags", []))
            if "source-map" in tags or "sourcemap" in tags:
                sourcemap_files.append(getattr(s, "location", "unknown"))
        if sourcemap_files:
            _anom("js_sourcemap",
                  f"Source maps exposed: {sourcemap_files[:3]}",
                  "Full source visible. Look for dev-only components (Admin.tsx, DebugPanel.tsx, impersonate())",
                  "Grep source map for: 'admin', 'debug', 'internal', 'bypass', 'impersonate', 'as_user'")

        # Feature flags / dev routes referenced in JS
        js_route_hints = []
        for s in rec.secrets:
            loc = getattr(s, "location", "") or ""
            if any(kw in loc.lower() for kw in ("admin", "debug", "internal", "impersonate", "bypass", "sudo")):
                js_route_hints.append(loc)
        if js_route_hints:
            _anom("js_dev_leftover",
                  f"JS references dev/admin paths: {js_route_hints[:5]}",
                  "Feature flags or dev-only routes shipped to prod bundle — the route exists on server",
                  "Test each referenced path — often works because 'feature flag off' is client-side only")

    # =========================================================
    # LAYER 4: File system anomalies — quick backup/config sweep
    # =========================================================
    _BACKUP_PATHS = [
        "/.env.bak", "/.env.old", "/.env.backup", "/.env.production",
        "/config.php.bak", "/config.js.old", "/wp-config.php.bak",
        "/backup.sql", "/dump.sql", "/database.sql", "/db_backup.sql",
        "/users.csv", "/emails.csv",
        "/.git/config", "/.git/HEAD", "/.git/index",
        "/.svn/entries", "/.hg/store",
        "/.DS_Store", "/thumbs.db",
        "/package.json.bak", "/composer.json.bak",
        "/id_rsa", "/id_dsa", "/.ssh/id_rsa",
        "/private.key", "/server.key",
    ]

    async with _httpx.AsyncClient(follow_redirects=False, timeout=5.0, verify=False) as client:  # noqa: S501
        # Catch-all baseline: an SPA / soft-404 returns 200 + index.html for every backup path,
        # otherwise flooding this with fake "backup_file accessible" anomalies. Only filter when a
        # random non-existent path ITSELF returns 200 (host serves 200-for-everything); a host with
        # real 404s keeps every hit (admin_recon.is_catchall_shell).
        _backup_catchall: str | None = None
        try:
            _bc = await client.get(f"{target}/{_uuid.uuid4().hex}-noexist-path",
                                   headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=4.0)
            _backup_catchall = _bc.text if _bc.status_code == 200 else None
        except Exception:
            logger.debug("suppressed exception", exc_info=True)

        async def _check_path(p: str):
            try:
                r = await client.get(target + p, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=4.0)
                if r.status_code < 300 and len(r.content) > 8:
                    if r.status_code == 200 and is_catchall_shell(r.text, _backup_catchall):
                        return
                    _anom("backup_file",
                          f"Backup/config file accessible: {target + p} → HTTP {r.status_code}, {len(r.content)} bytes",
                          "Backup files should never be webroot-accessible. Contents likely reveal secrets/data.",
                          f"curl -s {target + p} | head -50")
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

        await _aio.gather(*[_check_path(p) for p in _BACKUP_PATHS])

    # =========================================================
    # LAYER 5: Findings-based anomalies (things already discovered)
    # =========================================================
    origin_ip = next((f.raw["origin_ip"] for f in findings_all if f.raw and f.raw.get("origin_ip")), None)
    if origin_ip:
        _anom("infra",
              f"Origin IP exposed: {origin_ip} (WAF bypass)",
              "WAF configured but origin firewall didn't include IP whitelist for edge only",
              f"Every scan/probe should now target {origin_ip} with Host header — WAF dead")

    # Detect if debug endpoint findings exist
    debug_findings = [f for f in findings_all if any(k in f.name.lower() for k in ("debug", "actuator", "metrics", "phpinfo"))]
    if debug_findings:
        _anom("info_disclosure",
              f"{len(debug_findings)} debug/info endpoint(s) found: {[f.name for f in debug_findings[:3]]}",
              "Debug endpoints leak env vars, DB URLs, internal IPs — pivot goldmine",
              "For each: extract any credential-looking value → try as auth on other services")

    # =========================================================
    # LAYER 6: Auth token in URL check
    # =========================================================
    # Check if endpoint examples have token= or api_key= in query strings
    token_in_url = []
    for e in endpoints:
        for ex in e.examples:
            if any(k in ex.lower() for k in ("token=", "api_key=", "apikey=", "auth=", "session=", "sig=")):
                token_in_url.append(ex[:100])
    if token_in_url:
        _anom("auth_in_url",
              f"Auth tokens in query strings: {token_in_url[:3]}",
              "Tokens in URL = logged in access logs, referer headers, browser history, proxy caches",
              "Check server logs / analytics for logged tokens; check Referer leak to third parties")

    # =========================================================
    # LAYER 7: Response schema divergence (probe with different params)
    # =========================================================
    # For GET endpoints with {id}, check if adding admin=true / debug=true reveals more fields
    if endpoints:
        get_endpoints_with_id = [e for e in endpoints if e.method.upper() == "GET" and "{" in e.path_template and e.examples][:5]
        async with _httpx.AsyncClient(follow_redirects=False, timeout=6.0, verify=False) as client:  # noqa: S501
            for e in get_endpoints_with_id:
                url = e.examples[0]
                try:
                    normal = await client.get(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=5.0)
                    if normal.status_code != 200:
                        continue
                    normal_len = len(normal.content)
                    # Try with admin flag / verbose param
                    for param in ("?admin=1", "?debug=1", "?verbose=true", "?include=all", "?fields=*", "?expand=true"):
                        try:
                            sep = "&" if "?" in url else "?"
                            r = await client.get(url + sep + param[1:], headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=5.0)
                            if r.status_code == 200 and len(r.content) > normal_len * 1.3:
                                _anom("response_bloat",
                                      f"Adding {param[1:]} increased response size {normal_len} → {len(r.content)} bytes on {url}",
                                      "Extra fields returned = hidden data (admin fields, internal metadata, PII)",
                                      f"Diff the two responses: bare vs {url + sep + param[1:]}")
                                break
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)

    # Sort by category severity
    priority = {"backup_file": 0, "js_sourcemap": 1, "js_secrets": 1, "infra": 1,
                "response_bloat": 2, "api_versions": 2, "cors": 2, "cookie": 3,
                "errors": 3, "auth_in_url": 3, "info_disclosure": 3, "api_boundary": 4,
                "methods": 4, "js_dev_leftover": 4, "api_surface": 5, "headers": 6}
    anomalies.sort(key=lambda a: priority.get(a["category"], 9))

    return {
        "ok": True,
        "target": target,
        "job_id": job_id,
        "anomalies_count": len(anomalies),
        "anomalies": anomalies,
        "categories": sorted(set(a["category"] for a in anomalies)),
        "instruction": (
            "These are RAW anomalies — YOU reason from them to attack chains. "
            "Ask yourself: given anomaly X in context of this app, what did the dev fuck up? "
            "What CHAIN of two or three anomalies here creates a real CRIT? "
            "Do NOT treat this as a checklist — treat each anomaly as a signal to investigate."
        ),
    }
@mcp.tool()
async def run_param_discovery(job_id: str, role: str | None = None) -> dict:
    """Discover hidden query parameters on a job's endpoints (Arjun-style).

    Finds parameters an endpoint silently accepts — especially id parameters
    (``userId``, ``studentId`` …) that are the usual way an ownership filter gets
    bypassed. Optionally authenticated via ``role``. Read-only (GET). Returns the
    discovered params per endpoint and flags the IDOR-relevant ones as leads.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if role is not None and not role_manager.has_role(role):
        return _err(f"Unknown role '{role}'.", reason="unknown_role")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(f"Job is {job.status.value}; surface not ready.", reason="not_ready")

    endpoint_map = combined_endpoint_map(job_manager, job_id, job)
    if endpoint_map is None:
        return _err(
            "No attack surface. Run 'discovery'/'katana'/'jsrecon' first.", reason="no_surface"
        )

    headers: dict[str, str] = {}
    if role is not None:
        try:
            session = await role_manager.get_session(role)
        except AuthError as exc:
            return _err(f"Authentication failed for role '{role}': {exc}", reason="auth_failed")
        headers = dict(session.headers)
        if session.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())

    import time as _time
    deadline = _time.monotonic() + settings.paramminer_total_timeout
    get_urls = [
        e.examples[0] for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ][: settings.paramminer_max_endpoints]

    results: list[EndpointParams] = []
    findings: list[Finding] = []
    for url in get_urls:
        if _time.monotonic() >= deadline:
            break
        try:
            params = await param_miner.mine(url, headers=headers, deadline=deadline)
        except Exception as exc:  # never let one endpoint break the run
            logger.debug("param mining failed for %s: %s", url, exc)
            continue
        if not params:
            continue
        interesting = classify(params)
        results.append(EndpointParams(url=url, discovered=params, interesting=interesting))
        if interesting:
            findings.append(Finding(
                scanner="paramminer", category="recon", target=url,
                host=urlparse(url).hostname or "", endpoint=url,
                name="Hidden parameter(s) discovered (IDOR lead)",
                description=(
                    f"{url} silently accepts undocumented parameter(s): {interesting}. "
                    "Id-like params are a common way to bypass per-user filtering — "
                    "test them with the BOLA/IDOR agent (e.g. another user's id)."
                ),
                severity=Severity.INFO,
                tags=["recon", "paramminer", "idor-lead"],
                remediation="Validate/whitelist accepted parameters; never trust client-supplied ids for authorization.",
                raw={"template-id": f"paramminer-{url}", "params": params, "interesting": interesting},
                oracle_type=OracleType.CONTRACT,
            ))

    report = ParamMinerResult(
        job_id=job_id, target=endpoint_map.base_url, endpoints=results, findings=findings,
        stats={"endpoints_mined": len(get_urls), "with_params": len(results),
               "with_interesting": sum(1 for r in results if r.interesting)},
    )
    return {"ok": True, **report.model_dump(mode="json")}
@mcp.tool()
def mark_tested(
    job_id: str,
    vuln_class: str,
    endpoint: str,
    result: str,
    note: str = "",
    roles: list[str] | None = None,
    method: str = "",
    request_context: dict | None = None,
    environment_context: dict | None = None,
) -> dict:
    """Record that a vulnerability class was manually tested on an endpoint.

    Use this after a manual ``probe_as`` chain to preserve coverage context across
    context windows — so the next session doesn't re-test the same surface.

    ``vuln_class`` — normalized class name: ``"bola_read"``, ``"bfla"``, ``"jwt_audit"``,
    ``"massassign"``, ``"otp_disclosure"``, ``"payment_bypass"``, ``"ssrf"``, etc.
    ``result``     — one of: ``crit``, ``high``, ``clean``, ``blocked``, ``partial``.
    ``endpoint``   — URL or pattern tested, e.g. ``"/courses/api/v1/courses/user/{id}/enrolled"``.
    ``note``       — one-line outcome summary (optional).
    ``roles``      — roles used in the test (optional, defaults to all configured roles).
    ``method``     — HTTP method when this records a concrete request.
    ``request_context`` — request shape/values used only to calculate a SHA-256 fingerprint;
        raw data is never persisted.
    ``environment_context`` — optional build/session/tool marker. Changing it deliberately
        invalidates equivalence and makes the same request eligible for a re-test.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    try:
        pr = ProbeResult(result)
    except ValueError:
        valid = [r.value for r in ProbeResult]
        return _err(f"Invalid result '{result}'. Valid: {valid}", reason="bad_request")
    memory_record = _log_probe(
        job_id, "mark_tested", vuln_class, endpoint,
        roles or role_manager.list_roles(), pr, note,
        method=method, request=request_context, context=environment_context,
        metadata={"manual": True},
    )
    return {
        "ok": True,
        "recorded": {"vuln_class": vuln_class, "endpoint": endpoint, "result": result},
        "memory": memory_record,
    }
@mcp.tool()
def get_probe_log(job_id: str, vuln_class: str = "", limit: int = 50) -> dict:
    """Return the per-job coverage log — every tested class / endpoint and its outcome.

    Use this to see exactly what has been tested, not just the summary counts from
    ``get_scan_status``. Especially useful after ``hunt_hypothesis`` fires to review
    which hypotheses landed and which were refuted.

    ``vuln_class`` — optional filter, e.g. ``"hunt_hypothesis"``, ``"bola_read"``.
    ``limit``      — max records to return (default 50, newest first). Pass 0 for all.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    records = _job_store.load_probe_log(job_manager._work_dir, job_id)
    if vuln_class:
        records = [r for r in records if r.vuln_class == vuln_class]
    total = len(records)
    if limit and limit > 0:
        records = records[-limit:]  # newest last in JSONL → take tail
    memory = job_manager.engagement_memory
    return {
        "ok": True,
        "total": total,
        "returned": len(records),
        "records": [r.model_dump(mode="json") for r in records],
        "engagement_id": memory.engagement_for_job(job_id) if memory else None,
    }


def _engagement_memory_for_job(job_id: str):
    job = job_manager.get(job_id)
    if job is None:
        return None, None, _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    memory = job_manager.engagement_memory
    if memory is None:
        return job, None, _err("Engagement memory is unavailable.", reason="memory_unavailable")
    if memory.engagement_for_job(job_id) is None:
        try:
            memory.link_job(
                job.target,
                job_id,
                scope_key=scope_key_from_tokens(settings.scope_token_set),
            )
        except Exception as exc:
            return job, None, _err(f"Could not initialize engagement memory: {exc}",
                                   reason="memory_error")
    return job, memory, None


@mcp.tool()
def get_engagement_memory(job_id: str, limit: int = 25, max_age_days: int = 14) -> dict:
    """Resume a multi-day attack without repeating already-settled probes.

    Returns all jobs linked to this target/scope, the latest result for each exact
    probe fingerprint, per-class coverage, known hits, stale records, and the
    BLOCKED/PARTIAL work that remains UNTESTED.  ``max_age_days`` controls when a
    previously terminal result becomes stale and eligible for re-test.
    """
    _job, memory, error = _engagement_memory_for_job(job_id)
    if error:
        return error
    summary = memory.summary(job_id=job_id, limit=limit, max_age_days=max_age_days)
    if summary is None:
        return _err("No engagement memory for this job.", reason="memory_not_found")
    return {
        "ok": True,
        **summary,
        "knowledge_graph": f"get_target_knowledge_graph('{job_id}')",
    }


def _knowledge_graph_mermaid(graph: dict, max_nodes: int) -> str:
    """Compact Mermaid projection for operator-facing previews."""
    selected = graph.get("nodes", [])[: max(1, min(max_nodes, 300))]
    selected_ids = {node["id"] for node in selected}
    aliases = {node["id"]: f"n{idx}" for idx, node in enumerate(selected)}

    def clean(value: str) -> str:
        return str(value).replace('"', "'").replace("\n", " ")[:100]

    lines = ["flowchart LR"]
    shapes = {
        "target": ('(["', '"])'),
        "host": ('["', '"]'),
        "endpoint": ('["', '"]'),
        "attack_class": ('{{"', '"}}'),
        "hypothesis": ('(["', '"])'),
        "probe": ('("', '")'),
        "role": ('["', '"]'),
        "job": ('["', '"]'),
        "target_model": ('["', '"]'),
        "capability": ('(["', '"])'),
    }
    for node in selected:
        left, right = shapes.get(node.get("kind"), ('["', '"]'))
        lines.append(f"  {aliases[node['id']]}{left}{clean(node.get('label', ''))}{right}")
    for edge in graph.get("edges", []):
        if edge["source"] in selected_ids and edge["target"] in selected_ids:
            lines.append(
                f"  {aliases[edge['source']]} -->|{clean(edge['relation'])}| "
                f"{aliases[edge['target']]}"
            )
    return "\n".join(lines)


@mcp.tool()
def get_target_knowledge_graph(
    job_id: str,
    max_age_days: int = 14,
    gap_limit: int = 100,
    include_mermaid: bool = False,
    mermaid_max_nodes: int = 80,
) -> dict:
    """Build the per-target attack knowledge graph across every linked scan job.

    Graph shape: target → hosts → endpoints → probes/hypotheses → outcomes, with
    role and attack-class edges. ``gaps`` lists expected classes never tested,
    blind/stale coverage, discovered endpoints with no matching focused probe,
    and hypotheses still needing follow-up. The graph is derived from immutable
    ledger facts on every call, so it cannot drift from what actually ran.
    """
    job, memory, error = _engagement_memory_for_job(job_id)
    if error:
        return error
    summary = memory.summary(job_id=job_id, limit=1, max_age_days=max_age_days)
    if summary is None:
        return _err("No engagement memory for this job.", reason="memory_not_found")

    discovered: list[dict] = []
    seen_routes: set[tuple[str, str]] = set()
    target_model: dict | None = None
    for linked_job_id in summary["jobs"]:
        linked_job = job_manager.get(linked_job_id)
        if linked_job is None:
            continue
        _ensure_target_model_loaded(linked_job)
        if target_model is None and getattr(linked_job, "_target_model", None):
            target_model = linked_job._target_model
        endpoint_map = combined_endpoint_map(job_manager, linked_job_id, linked_job)
        if endpoint_map is None:
            continue
        for endpoint in endpoint_map.endpoints:
            url = endpoint.examples[0] if endpoint.examples else urljoin(
                endpoint_map.base_url.rstrip("/") + "/",
                endpoint.path_template.lstrip("/"),
            )
            key = (endpoint.method.upper(), url)
            if key in seen_routes:
                continue
            seen_routes.add(key)
            discovered.append({
                "method": endpoint.method.upper(),
                "url": url,
                "source": "combined_endpoint_map",
            })

    aliases = {
        "bola": ("bola_read",),
        "canary_create_bola": ("canary_bola",),
        "massassign": ("massassign_update", "mass_assignment"),
        "idor_sweep": ("action_bola", "uuid_v1_bola"),
    }
    graph = memory.knowledge_graph(
        job_id=job_id,
        expected_classes=_job_store._COVERAGE_STAGES,
        class_aliases=aliases,
        discovered_endpoints=discovered,
        target_model=target_model or getattr(job, "_target_model", None),
        max_age_days=max_age_days,
        gap_limit=gap_limit,
    )
    if graph is None:
        return _err("No engagement graph for this job.", reason="memory_not_found")
    out = {"ok": True, **graph}
    if include_mermaid:
        out["mermaid"] = _knowledge_graph_mermaid(graph, mermaid_max_nodes)
    return out


@mcp.tool()
def should_retest(
    job_id: str,
    vuln_class: str,
    endpoint: str,
    roles: list[str] | None = None,
    method: str = "",
    request_context: dict | None = None,
    environment_context: dict | None = None,
    max_age_days: int = 14,
) -> dict:
    """Decide whether an exact probe is new, stale, inconclusive, or redundant.

    The decision is fingerprint-based, not endpoint-only: method, roles, request
    hash, and optional environment context must all match.  Only fresh exact
    CLEAN/HIGH/CRIT results are suppressible. BLOCKED/PARTIAL always return
    ``should_retest=true`` because they are not trustworthy negatives.
    """
    _job, memory, error = _engagement_memory_for_job(job_id)
    if error:
        return error
    decision = memory.should_retest(
        job_id=job_id,
        vuln_class=vuln_class,
        endpoint=endpoint,
        roles=roles or [],
        method=method,
        request=request_context,
        context=environment_context,
        max_age_days=max_age_days,
    )
    return {"ok": True, **decision}


@mcp.tool()
def invalidate_probe_memory(job_id: str, fingerprint: str, reason: str) -> dict:
    """Mark a remembered probe stale after a deploy, session change, or bad oracle."""
    if not reason.strip():
        return _err("reason is required", reason="bad_request")
    _job, memory, error = _engagement_memory_for_job(job_id)
    if error:
        return error
    return memory.invalidate(job_id=job_id, fingerprint=fingerprint, reason=reason)
