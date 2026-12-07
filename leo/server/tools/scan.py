"""Scan-lifecycle MCP tools: start (full/quick/start/deep/ultra) and read progress (status/results/new findings)."""

from __future__ import annotations

import logging


from ...auth import AuthError, ScanAuth
from ...correlation_ai.platform_fingerprint import PLATFORM_PLAYBOOKS as _PLATFORM_PLAYBOOKS
from ... import evasion as _evasion
from ...discovery import DISCOVERY_SCANNER
from ...exposure import EXPOSURE_SCANNER
from ...jsrecon import JSRECON_SCANNER
from ... import job_store as _job_store
from ...models import JobStatus, Severity
from ...scanners import blanket_scanner_options, blanket_scanners
from ...scope_guard import ScopeError

from ..state import (
    _available_scanners,
    _deep_in_progress,
    _deep_summaries,
    job_manager,
    mcp,
    role_manager,
    scope_guard,
    settings,
)
from ..helpers import (
    _compact_finding,
    _ensure_target_model_loaded,
    _err,
    _spawn_background,
)
from ..scan_runner import (
    _deep_after_job,
    _deep_scan_job,
    _start_full_scan,
    _ultra_after_job,
)
from .report import correlate_findings, generate_report, verify_findings

logger = logging.getLogger("leo.server.tools.scan")

__all__ = [
    'full_scan',
    'quick_scan',
    'start_scan',
    'get_scan_status',
    'get_scan_results',
    'get_new_findings',
    'deep_scan',
    'ultra_scan',
]


@mcp.tool(structured_output=False)
async def full_scan(
    target: str,
    role: str | None = None,
    deep: bool = True,
    active: bool = True,
    profile: str = "",
    host_fanout: bool = True,
    sessions: list[dict] | None = None,
    auto_provision: bool | None = None,
    proxy: str = "",
) -> dict:
    """Full automatic scan — maximum coverage, zero configuration.

    Launches every installed scanner: crawler, JS-recon, subfinder, nuclei, sqlmap,
    dalfox, BOLA/IDOR chain, JWT/OAuth audit, SSRF, CSRF, WebSocket, proto pollution,
    deserialization, cache deception, mass assignment, rate-limit, user enum, admin panels.
    deep=True (default) runs the full authz attack chain. active=True fires live payloads.

    Args:
        target: URL or hostname you OWN or are AUTHORIZED to test
            (e.g. ``https://example.com``). The scan sends attack payloads.
        role: optional role from ``roles.yaml`` for authenticated scanning
            (not needed — ``deep`` auto-provisions throwaway accounts via public
            signup to reach BOLA/IDOR on its own).
        deep: run the deep critical-detector chain after the surface scan
            (default ``True``). Set ``False`` for a fast surface-only sweep.
        active: enable payload-sending scanners — Nuclei ``-dast`` value fuzzing
            (SQLi/XSS/SSTI/cmd-injection), Dalfox, sqlmap (default ``True`` for
            full coverage). **This sends mutated/attack payloads**, so only run it
            against targets you are authorized to test. Set ``False`` for a
            prod-safe, read-only passive scan.
        profile: optional speed preset that OVERRIDES ``deep``/``active``:
            ``"fast"`` — skip the Nuclei template + injection flood entirely; return
            the exposure / authz / takeover criticals only (admin & DB-panel access,
            BOLA/IDOR, subdomain takeover) — the quickest path to "access to the
            admin/DB" findings. ``"balanced"`` — deep authz + WAF-aware Nuclei
            (severity-filtered, no ``-dast`` flood). ``"deep"`` — everything (same as
            the default flags). Leave empty to use ``deep``/``active`` as given.
        host_fanout: after the apex deep pass, promote the highest-scored discovered
            hosts (dev/staging mirrors, ``admin``/``api`` subdomains, bare IPs) to
            first-class deep targets — each gets its OWN WAF fingerprint, so a no-WAF
            dev mirror receives the full Nuclei flood while the WAF'd apex stayed
            tag-limited. This is where the *unauthenticated* criticals live: the apex
            is the hardened front, the criticals sit on the host nobody fronted with
            the WAF. Bounded + sequential (``settings.max_fanout_hosts``, default 6).
            Default ``True``; set ``False`` to scan only the apex.
        sessions: behind-login in ONE call — a list of logged-in browser sessions, each
            ``{"role": "...", "cookie": "...", "authorization": "...", "canary": "...",
            "privilege": 1}`` (cookie and/or authorization required; canary recommended).
            Each is registered as a scan principal up front, so the deep pass's authed
            re-crawl + cross-user access-control/BOLA run against them automatically. Pass
            **two** user sessions, each with its own email as ``canary``, to get decisive
            zero-FP horizontal IDOR (principal A's response carrying B's canary = proven
            cross-account read). The surface crawl runs authenticated as the first session.
            For OTP/SMS/SSO logins the scanner can't drive: log in once in the browser,
            copy each account's Cookie header, pass them here.
        auto_provision: auto-register throwaway accounts via open signup for
            authenticated BOLA/IDOR coverage (default from server settings).
        proxy: HTTP/SOCKS proxy URL for VPS routing (e.g.
            ``"socks5://127.0.0.1:1080"``). Hot-added to the evasion proxy
            pool — all scanners use it automatically.

    Returns:
        ``{"ok": True, "job_id": ..., "scanners": [...], ...}`` immediately.
        Track progress with ``get_scan_status(job_id)``; deep findings land on
        the same job and show up in correlate_findings / generate_report.
    """
    if proxy:
        pool = _evasion._active_pool
        if pool is None:
            pool = _evasion.ProxyPool(proxies=[])
            _evasion.configure(pool=pool, randomize_ua=_evasion._active_randomize_ua,
                               spoof_ip=_evasion._active_spoof_ip)
        pool.add_proxy(proxy)
        logger.info("full_scan: hot-added proxy %s", proxy)
    ctx = await _start_full_scan(
        target, role, deep, active, profile, host_fanout, sessions,
    )
    if not ctx.get("ok"):
        return ctx
    job = ctx["job"]
    deep = ctx["deep"]
    registered_roles = ctx["registered_roles"]
    canaries_set = ctx["canaries_set"]

    # Schedule the deep critical-detector pass in the BACKGROUND once the surface scan
    # finishes; full_scan returns the job_id immediately so the caller can keep working
    # and poll get_scan_status. (ultra_scan() awaits the multi-pass version inline instead.)
    if deep:
        _spawn_background(
            _deep_after_job(
                job.job_id, active=ctx["active"], surface_scan=ctx["surface_scan"],
                host_fanout=ctx["host_fanout"], auto_provision=auto_provision,
            ),
            name=f"deep-{job.job_id}",
        )
    result = {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "scanners": job.scanners,
        "scanner_count": len(job.scanners),
        "role": ctx["role"],
        "authenticated": ctx["authenticated"],
        "imported_sessions": registered_roles or None,
        "canaries_registered": canaries_set,
        "deep": deep,
        "active": ctx["active"],
        "profile": ctx["profile"] or None,
        "surface_scan": ctx["surface_scan"],
        "added_to_allowlist": ctx["added_to_allowlist"],
        "message": (
            f"Full scan started ({ctx['profile'] or 'custom'} profile): "
            f"{len(job.scanners)} scanners on {job.target}"
            + (" + deep critical pass after" if deep else "")
            + (
                f". Behind-login: {len(registered_roles)} session(s) imported "
                f"({canaries_set} with canary) → authed re-crawl + cross-user IDOR."
                if registered_roles else ""
            )
            + f" Track with get_scan_status('{job.job_id}')."
        ),
    }
    return result
@mcp.tool(structured_output=False)
async def quick_scan(
    target: str,
    role: str | None = None,
) -> dict:
    """Fast unauth-critical scan — finds criticals in ~10 min instead of 3+ hours.

    Runs only the fast discovery layers (httpx probe, JS recon, exposure-panel check,
    subfinder) then immediately fires the deep critical-detector chain focused on
    **unauthenticated** criticals:

    * Service exposure — Redis, Memcached, MongoDB, Elasticsearch, Docker API, etcd,
      Kubernetes on all discovered hosts (the class of "forgot to firewall the port")
    * OpenAPI spec autodiscovery — 12 common paths, finds hidden API maps
    * Unauthenticated IDOR (GET) — anonymous access to object endpoints
    * Unauthenticated write — PATCH/POST/PUT/DELETE without auth (BOLA write class)
    * Credential scan — VK tokens, JWTs, API keys in unauthenticated responses
    * CORS, CSRF, subdomain takeover, JWT forgeability, OAuth posture

    **Skipped intentionally (they cause the 3-hour runtime):**
    nuclei (6000+ templates), sqlmap, dalfox, ffuf, paraminer.
    Run ``full_scan`` after this if you want the injection/CVE pass.

    Args:
        target: URL or hostname to scan (must already be allowlisted).
        role: optional role from ``roles.yaml`` for authenticated IDOR testing.

    Returns ``{"ok": True, "job_id": ..., "estimated_minutes": 10}`` immediately.
    Track with ``get_scan_status(job_id)``.
    """
    tokens = settings.scope_token_set
    scope_token = next(iter(tokens)) if tokens else "auto-token"

    try:
        parsed = scope_guard.validate(target, scope_token, actor="quick_scan")
    except ScopeError as exc:
        return _err(str(exc), reason="scope_rejected")

    # Fast scanners only — skip nuclei, sqlmap, dalfox, ffuf, schemathesis (slow).
    _SLOW = frozenset({"nuclei", "sqlmap", "dalfox", "ffuf", "schemathesis", "zap", "zap-full", "zap-api"})
    requested = [
        s.name for s in blanket_scanners() if s.name not in _SLOW
    ] + [DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER]

    if not requested:
        return _err(
            "No fast scanners available (install subfinder / httpx_probe).",
            reason="no_scanners",
        )

    auth: ScanAuth | None = None
    if role:
        if not role_manager.has_role(role):
            return _err(
                f"Unknown role '{role}'. Configured: "
                f"{', '.join(role_manager.list_roles()) or '(none)'}",
                reason="unknown_role",
            )
        try:
            session = await role_manager.get_session(role)
        except AuthError as exc:
            return _err(f"Authentication failed for role '{role}': {exc}", reason="auth_failed")
        auth = session.as_scan_auth()

    job = job_manager.start_job(
        parsed.raw, requested, auth=auth,
        scanner_options=blanket_scanner_options(requested) or None,
    )
    _spawn_background(
        _deep_after_job(job.job_id, active=True), name=f"quick-deep-{job.job_id}"
    )
    result = {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "scanners": job.scanners,
        "scanner_count": len(job.scanners),
        "role": role,
        "deep": True,
        "active": True,
        "added_to_allowlist": False,
        "estimated_minutes": 10,
        "skipped_slow": sorted(_SLOW),
        "message": (
            f"Quick scan started: {len(job.scanners)} fast scanner(s) on {job.target} "
            f"+ unauth-critical deep pass. "
            f"Track with get_scan_status('{job.job_id}'). "
            f"Skipped slow scanners: {', '.join(sorted(_SLOW))}."
        ),
    }
    return result
@mcp.tool(structured_output=False)
async def start_scan(
    target: str,
    scanners: list[str],
    scope_token: str,
    role: str | None = None,
) -> dict:
    """Start an authorized scan and return a ``job_id`` immediately.

    The target is validated by the scope guard (valid ``scope_token`` AND host on
    the allowlist) before anything runs. Scanners execute in the background.

    Args:
        target: URL or host to scan (must be in the allowlist).
        scanners: scanner names to run (e.g. ``["nuclei", "ffuf"]``). Empty =
            every installed, implemented scanner.
        scope_token: authorization token proving the scan is permitted.
        role: optional role name (from ``roles.yaml``). When set, the scanners run
            authenticated using that role's live session (cookies / bearer token).

    Returns:
        ``{"ok": True, "job_id": ..., "status": "queued", ...}`` on success, or
        an error envelope if authorization or validation fails.
    """
    # 1) Authorization + scope.
    try:
        parsed = scope_guard.validate(target, scope_token)
    except ScopeError as exc:
        return _err(str(exc), reason="scope_rejected")

    # 2) Resolve the scanner list. An explicit list is honoured verbatim (the caller
    #    chose); the default set drops non-blanket adapters that need special input.
    requested = scanners or [s.name for s in blanket_scanners()]
    unknown = [name for name in requested if name not in _available_scanners]
    if unknown:
        return _err(
            f"Unknown scanner(s): {', '.join(unknown)}. "
            f"Available: {', '.join(_available_scanners)}",
            reason="unknown_scanner",
        )
    if not requested:
        return _err(
            "No runnable scanners selected (none installed).",
            reason="no_scanners",
        )

    # 3) Resolve the optional authenticated-scanning role.
    auth: ScanAuth | None = None
    if role:
        if not role_manager.has_role(role):
            return _err(
                f"Unknown role '{role}'. Configured: "
                f"{', '.join(role_manager.list_roles()) or '(none)'}",
                reason="unknown_role",
            )
        try:
            session = await role_manager.get_session(role)
        except AuthError as exc:
            return _err(f"Authentication failed for role '{role}': {exc}",
                        reason="auth_failed")
        auth = session.as_scan_auth()

    # 4) Launch in the background (provisioning each scanner's derivable defaults,
    #    e.g. naabu's curated ports, so a requested port-recon actually runs).
    job = job_manager.start_job(
        parsed.raw, requested, auth=auth,
        scanner_options=blanket_scanner_options(requested) or None,
    )
    result = {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "scanners": job.scanners,
        "role": role,
        "authenticated": auth is not None,
        "message": "Scan queued. Poll get_scan_status(job_id) for progress.",
    }
    return result
def _compact_deep_status(deep: dict | None) -> dict | None:
    """Keep the frequent status-poll response bounded.

    A deep summary also contains every stage result and the full coverage map. That
    is useful for an explicit diagnostic read, but it makes every polling request
    increasingly expensive as a deep scan grows. The detailed form remains available
    through ``get_scan_status(..., include_details=True)``.
    """
    if not deep:
        return deep

    compact = {
        key: deep[key]
        for key in (
            "ok", "ran", "roles", "total_findings", "by_severity",
            "critical", "high", "perimeter_only",
        )
        if key in deep
    }
    coverage = deep.get("coverage")
    if isinstance(coverage, dict):
        compact_coverage = {
            key: coverage[key]
            for key in (
                "authenticated", "identities", "perimeter_only", "verdict",
                "reason", "warnings",
            )
            if key in coverage
        }
        failures = coverage.get("detector_failures")
        if failures:
            # Keep the error signal visible without replaying an unbounded stage map.
            compact_coverage["detector_failures"] = failures[:10]
            compact_coverage["detector_failures_truncated"] = len(failures) > 10
        class_coverage = coverage.get("class_coverage")
        if isinstance(class_coverage, dict):
            compact_coverage["classes_tracked"] = len(class_coverage)
        compact["coverage"] = compact_coverage
    return compact


@mcp.tool()
def get_scan_status(job_id: str, include_details: bool = False) -> dict:
    """Return the current status and progress of a job.

    The default response is intentionally small and safe to poll frequently. Pass
    ``include_details=True`` when the scan is done (or when diagnosing a failure) to
    include the full deep-stage map, probe coverage, and engagement-memory summary.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    deep = _deep_summaries.get(job_id)
    deep_running = job_id in _deep_in_progress
    is_done = job.status not in (JobStatus.QUEUED, JobStatus.RUNNING)

    # Build context-aware next-step suggestions when the scan is complete.
    # DO NOT include generate_report here — only call that when the user asks.
    next_steps: list[str] | None = None
    if is_done:
        steps: list[str] = []
        if deep_running:
            # Surface scanners are done but the deep critical pass (BOLA / authz / admin /
            # datastore — where the crits are) is STILL running. Tell the caller to poll
            # again instead of concluding "done, nothing found" from the surface alone.
            steps.append(
                f"Deep critical pass still running — call get_scan_status('{job_id}') "
                "again in ~30s. The surface scanners finished first; BOLA / authz / "
                "admin-panel / datastore findings land only when the deep pass completes."
            )
        if deep:
            not_authed = deep.get("perimeter_only") or not deep.get("roles")
            if not_authed:
                steps.append(
                    "import_session(role='user', cookie='...') — import a real "
                    "browser session to test BOLA / IDOR / BFLA behind login, "
                    "then call deep_scan(job_id) again"
                )
            total = (deep.get("total_findings") or 0) + len(job.all_findings())
            if total:
                steps.append(
                    f"correlate_findings('{job_id}') — deduplicate and group "
                    f"the {total} raw findings into unique issues"
                )
                steps.append(
                    f"verify_findings('{job_id}') — re-probe findings to confirm "
                    "they are real (drops false positives)"
                )
        next_steps = steps

    # Top critical/high findings found so far — visible mid-scan so the caller
    # can react without waiting for the full job to finish. Each carries a no-network
    # likely_fp flag (static-fp-preflight) so a shaky crit is visible before it is trusted.
    from ...correlation import fp_preflight as _fp_preflight, crit_trust_tally as _crit_trust_tally
    _hot_sev = {Severity.CRITICAL, Severity.HIGH}
    _all_f = job.all_findings()
    _hot = sorted(
        [f for f in _all_f if f.severity in _hot_sev],
        key=lambda f: f.severity.rank,
        reverse=True,
    )[:5]
    hot_findings = [
        {"severity": f.severity.value, "name": f.name,
         "endpoint": f.endpoint, "scanner": f.scanner,
         **({"likely_fp": _fp} if (_fp := _fp_preflight(f)) else {})}
        for f in _hot
    ] or None
    trust_tally = _crit_trust_tally(_all_f)

    deep_view = deep if include_details else _compact_deep_status(deep)
    status_out = {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "progress": job.progress,
        "completed_scanners": job.completed_scanners,
        "total_scanners": job.total_scanners,
        "scanners": [
            {
                "scanner": r.scanner,
                "status": r.status.value,
                "findings": len(r.findings),
                "summary": r.summary,
            }
            for r in job.results
        ],
        "deep_scan": deep_view,
        "deep_pass": (
            "running" if deep_running else "done" if deep else "not_run"
        ),
        **(
            {"detector_failures": (deep.get("coverage") or {}).get("detector_failures")}
            if deep and (deep.get("coverage") or {}).get("detector_failures")
            else {}
        ),
        # Silent-trichotomy coverage map (FIRED_CLEAN/FIRED_BLIND/DID_NOT_RUN) hoisted to
        # top-level for glance-ability — the full map also lives under deep_scan.coverage.
        **(
            {"class_coverage": (deep.get("coverage") or {}).get("class_coverage")}
            if include_details and deep and (deep.get("coverage") or {}).get("class_coverage")
            else {}
        ),
        "error": job.error,
        **({"hot_findings": hot_findings} if hot_findings else {}),
        **({"next_steps": next_steps} if next_steps else {}),
        **(
            {"crit_trust": trust_tally}
            if (trust_tally["crit"]["total"] or trust_tally["high"]["total"])
            else {}
        ),
    }
    if include_details:
        status_out["tested_classes"] = (
            _job_store.probe_log_summary(job_manager._work_dir, job.job_id) or None
        )
    else:
        status_out["details_hint"] = (
            f"Call get_scan_status('{job_id}', include_details=True) for full diagnostics."
        )
    _ensure_target_model_loaded(job)
    model = getattr(job, "_target_model", None)
    if model:
        status_out["target_model"] = model
        _platform = model.get("platform")
        if _platform:
            status_out["platform_detected"] = _platform
            _playbook = _PLATFORM_PLAYBOOKS.get(_platform)
            if _playbook and _playbook.get("chain"):
                status_out["escalation_hint"] = (
                    f"Platform '{_platform}' detected — fire this chain BEFORE generic BOLA: "
                    f"{_playbook['chain']} CRIT stop: {_playbook['crit_stop']}."
                )
    # Cross-job resume pulse: small enough for every status poll, but explicit about
    # inconclusive/stale work so a multi-day hunt neither loops nor claims false-clean.
    if include_details:
        try:
            _memory_store = job_manager.engagement_memory
            _memory = _memory_store.summary(job_id=job_id, limit=5) if _memory_store else None
            if _memory:
                status_out["engagement_memory"] = {
                    "engagement_id": _memory["engagement_id"],
                    "jobs": _memory["jobs"],
                    "attempts_total": _memory["attempts_total"],
                    "unique_probes": _memory["unique_probes"],
                    "status_counts": _memory["status_counts"],
                    "stale_count": _memory["stale_count"],
                    "needs_attention_count": _memory["needs_attention_count"],
                    "known_hits_count": _memory["known_hits_count"],
                    "needs_attention": _memory["needs_attention"],
                    "resume_with": f"get_engagement_memory('{job_id}')",
                }
        except Exception:
            logger.exception("Could not read engagement memory for status %s", job_id)
    return status_out
@mcp.tool()
def get_scan_results(job_id: str, compact: bool = True) -> dict:
    """Return raw normalized findings, including partial results while running.

    ``job.results`` is filled incrementally — each scanner's findings land the
    moment it finishes. So while the job is still running this returns whatever
    scanners have already completed, tagged ``partial: true``, letting the caller
    analyze early findings instead of waiting for the slowest scanner. A queued
    job (nothing started yet) still returns ``ok=False`` so the caller polls.

    ``compact`` (default ``True``) — return only ``{severity, name, endpoint, host,
    scanner, cvss, status, description[:200]}`` per finding, dropping ``raw``,
    ``evidence``, ``references``, and ``remediation``. Pass ``compact=False`` for
    the full finding objects (needed for report assembly or FP debugging).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status == JobStatus.QUEUED:
        return _err(
            "Job is queued; no scanner has finished yet.",
            reason="not_ready",
            status=job.status.value,
            progress=job.progress,
        )
    running = job.status == JobStatus.RUNNING
    if compact:
        results = [
            {
                "scanner": r.scanner,
                "status": r.status.value,
                "summary": r.summary,
                "findings": [_compact_finding(f) for f in r.findings],
            }
            for r in job.results
        ]
    else:
        results = [r.model_dump(mode="json") for r in list(job.results)]
    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "partial": running,
        "completed_scanners": job.completed_scanners,
        "total_scanners": job.total_scanners,
        "results": results,
        "total_findings": len(job.all_findings()),
    }
@mcp.tool()
def get_new_findings(
    job_id: str,
    since_index: int = 0,
    min_severity: str = "info",
) -> dict:
    """Cursor-based poll — returns only findings added since last check.

    Call repeatedly while the scan runs, passing the ``next_index`` from the
    previous response back as ``since_index``. Only findings at or above
    ``min_severity`` (``critical`` / ``high`` / ``medium`` / ``low`` / ``info``)
    are returned, so passing ``"high"`` keeps the payload small and actionable.

    ``partial: true`` means the scan is still running — keep polling.
    ``partial: false`` and an empty ``findings`` list means the scan is done
    and you have seen everything above the requested severity.

    Typical loop::

        idx = 0
        while True:
            r = get_new_findings(job_id, since_index=idx, min_severity="high")
            for f in r["findings"]:
                # react: start a targeted scan, import a session, flag a crit …
            idx = r["next_index"]
            if not r["partial"]:
                break
            # sleep ~30 s, then poll again
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    min_sev = Severity.from_str(min_severity)
    all_f = job.all_findings()
    slice_f = all_f[since_index:]
    filtered = [f for f in slice_f if f.severity.rank >= min_sev.rank]
    next_index = since_index + len(slice_f)

    out = {
        "ok": True,
        "job_id": job_id,
        "partial": job.status == JobStatus.RUNNING,
        "since_index": since_index,
        "next_index": next_index,
        "new_total": len(slice_f),
        "findings": [
            {
                "severity": f.severity.value,
                "name": f.name,
                "endpoint": f.endpoint,
                "host": f.host,
                "scanner": f.scanner,
                "description": f.description[:300] if f.description else "",
            }
            for f in filtered
        ],
    }
    from ...subdomain_recon import unscanned_discovered_hosts
    _unscanned = unscanned_discovered_hosts(job, _deep_summaries.get(job_id))
    if _unscanned:
        out["unscanned_discovered_hosts"] = {
            "count": len(_unscanned),
            "hosts": _unscanned[:40],
            "note": ("Leaked hosts/IPs with NO deep pass yet — re-sweep EACH (full_scan deep + "
                     "run_service_exposure + sweep_debug_endpoints + run_bola_scan). The crit is "
                     "usually on a sibling host that was in your OWN output (POSTMORTEM A4)."),
        }

    _ensure_target_model_loaded(job)
    _model = getattr(job, "_target_model", None) or {}
    _platform = _model.get("platform")
    if _platform:
        out["platform_detected"] = _platform
        _playbook = _PLATFORM_PLAYBOOKS.get(_platform)
        if _playbook and _playbook.get("chain"):
            out["escalation_hint"] = (
                f"Platform '{_platform}' detected — chain: {_playbook['chain']} "
                f"CRIT stop: {_playbook['crit_stop']}."
            )
    return out
@mcp.tool()
async def deep_scan(
    job_id: str,
    roles: list[str] | None = None,
    active: bool = True,
    auto_provision: bool | None = None,
) -> dict:
    """Run the full critical-detector chain over a finished job in one call.

    Two classes of critical, both stored on the job so ``correlate_findings`` /
    ``verify_findings`` / ``generate_report`` pick them up:

    * **Surface criticals (no auth, no IDOR needed)** — Nuclei templates run over the
      *entire* discovered surface (discovery + katana + jsrecon), not just the homepage
      the job scanned, so CVEs, exposed admin panels, default credentials, subdomain
      takeovers and (with ``active``) SQLi/XSS/SSTI/cmd-injection are caught on deep
      paths. With ``active`` it also runs Dalfox browser-verified XSS.
    * **Authz/business-logic criticals** — broken access control, BOLA/IDOR,
      SSRF→cloud-metadata credential theft, application-wide CSRF, JWT forgeability
      (alg=none / crackable HMAC secret), OAuth/OIDC account-takeover posture, and
      cross-principal GraphQL BOLA (when a schema was ``ingest_schema``'d). With ``active``
      it additionally runs mass-assignment privilege escalation and Host-header
      reset-poisoning (the latter needs an OAST collector).

    Each stage is isolated so one failure doesn't abort the rest. ``full_scan(deep=True)``
    triggers this automatically; call this tool to re-run the deep pass (e.g. after
    importing more sessions via ``import_session``) or when you started with ``deep=False``.

    Args:
        job_id: a finished scan job.
        roles: roles to drive the per-role detectors with. Defaults to every
            configured/imported role.
        active: enable payload-sending scanners (Nuclei ``-dast`` + Dalfox + sqlmap)
            over the parameterized + param-mined surface. Default ``True`` for full
            coverage — sends attack payloads, so only use where testing is authorized.
            Set ``False`` for a read-only passive pass.
        auto_provision: when no roles are configured, attempt the target's PUBLIC
            signup to mint two throwaway identities (``prov_a``/``prov_b``) so
            authenticated BOLA/IDOR/access-control runs without operator credentials.
            Defaults to the ``auto_provision`` server setting; pass ``false`` to never
            create test accounts on this run.

    Returns:
        A per-stage summary plus a severity tally (``critical`` / ``high`` counts) and a
        ``coverage`` verdict (did authenticated authz testing actually run, or was this
        perimeter-only — and if so, why).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; surface not ready.", reason="not_ready"
        )
    if roles:
        unknown = [r for r in roles if not role_manager.has_role(r)]
        if unknown:
            return _err(
                f"Unknown role(s): {', '.join(unknown)}. Configured: "
                f"{', '.join(role_manager.list_roles()) or '(none)'}",
                reason="unknown_role",
            )
    return await _deep_scan_job(
        job_id, roles, active=active, auto_provision=auto_provision
    )
@mcp.tool(structured_output=False)
async def ultra_scan(
    target: str,
    role: str | None = None,
    active: bool = True,
    host_fanout: bool = True,
    sessions: list[dict] | None = None,
    report_format: str = "markdown",
) -> dict:
    """Highest-assurance scan: surface → multi-pass deep → verify → report. ASYNC.

    Runs the deep critical pass through the ULTRA harness (``run_ultra_scan``):
    loops the deep detector chain in waves, re-scanning surface discovered by the
    previous wave until the surface stops growing (loop-until-dry) or the
    ``ultra_budget`` ceiling is hit, then attaches a completeness critic.

    Returns IMMEDIATELY with job_id (this is background — was blocking before, would
    time-out the MCP call). Poll get_scan_status(job_id); read get_attack_surface /
    get_new_findings while it runs. Ultra typically takes 30 min – 2 hours.

    Args:
        target: URL or hostname you OWN or are AUTHORIZED to test.
        role: optional role from ``roles.yaml`` for authenticated scanning.
        active: enable payload-sending scanners (default ``True``).
        host_fanout: after the apex, deep-scan the top discovered hosts too.
        sessions: behind-login browser sessions for authenticated / IDOR coverage.
        report_format: ``"markdown"`` (default) or ``"json"``.

    Returns:
        ``{"ok": True, "job_id": ..., "status": "queued", "mode": "ultra"}``
        immediately. Job runs in background; poll get_scan_status.
    """
    ctx = await _start_full_scan(
        target, role, True, active, "ultra", host_fanout, sessions,
    )
    if not ctx.get("ok"):
        return ctx
    job = ctx["job"]

    # Fire the ULTRA background chain (surface wait → deep waves → verify → report).
    # Runs detached so this MCP call returns immediately.
    async def _ultra_chain():
        try:
            await _ultra_after_job(
                job.job_id, active=ctx["active"], surface_scan=ctx["surface_scan"],
                host_fanout=ctx["host_fanout"],
            )
            await verify_findings(job.job_id, active=ctx["active"])
            correlate_findings(job.job_id)
            generate_report(job.job_id, format=report_format)
        except Exception:
            logger.exception("ultra_scan background chain failed for %s", job.job_id)

    _spawn_background(_ultra_chain(), name=f"ultra_scan:{job.job_id}")

    result = {
        "ok": True,
        "job_id": job.job_id,
        "target": target,
        "status": "queued",
        "mode": "ultra",
        "profile": "ultra",
        "message": (
            f"Ultra scan started (background). Poll get_scan_status({job.job_id!r}). "
            "Read get_attack_surface / get_new_findings during scan. "
            "Ultra runs surface → deep waves until surface stops growing → verify → correlate → report."
        ),
    }
    return result
