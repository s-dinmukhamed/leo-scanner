"""Scan command implementations for the Leo CLI."""

import asyncio

from .cli import (
    _auto_add_to_allowlist, _await_discovery, _await_job, _build_ctx,
    _err_out, _evasion_kwargs, _katana_options,
    _pick_scope_token, _progress, _save_deep_summary, _save_endpoint_map,
    _save_job, _save_js_recon, _spawn_detached_scan,
)


async def cmd_scan(args) -> dict:
    from .auth import AuthError
    from .deepscan import run_deep_scan
    from .discovery import DISCOVERY_SCANNER
    from .exposure import EXPOSURE_SCANNER
    from .jsrecon import JSRECON_SCANNER
    from .scanners import blanket_scanner_options, blanket_scanners
    from .scope_guard import ScopeError

    _SCAN_PROFILES = {
        "fast":     {"deep": True, "active": False, "surface_scan": False, "skip_slow": True},
        "balanced": {"deep": True, "active": False, "surface_scan": True,  "skip_slow": False},
        "deep":     {"deep": True, "active": True,  "surface_scan": True,  "skip_slow": False},
    }
    _SLOW = frozenset({"nuclei", "sqlmap", "dalfox", "ffuf", "schemathesis", "zap", "zap-full", "zap-api"})

    ctx = _build_ctx(**_evasion_kwargs(args))

    # --bg: detach and return a job_id immediately. Deep scans run for minutes;
    # a foreground process tied to a shell/tool call is routinely reaped after the
    # surface pass, losing the whole deep chain. The detached worker checkpoints
    # every stage to disk, so status/results observe it without a live foreground.
    if getattr(args, "bg", False) and not getattr(args, "bg_job_id", ""):
        return _spawn_detached_scan(ctx.work_dir)

    target = args.target
    deep = not getattr(args, "no_deep", False)
    active = not getattr(args, "no_active", False)
    surface_scan = True
    skip_slow = False
    profile = getattr(args, "profile", "") or ""

    if profile:
        preset = _SCAN_PROFILES.get(profile.lower())
        if preset is None:
            return _err_out(f"Unknown profile '{profile}'.", reason="bad_profile")
        deep, active = preset["deep"], preset["active"]
        surface_scan, skip_slow = preset["surface_scan"], preset["skip_slow"]

    # OWNER-ATTESTED max-recall mode: flip every conservative default that
    # suppresses recall. Only additive — pointed at infra the operator owns.
    # Mutating ctx.settings before start_job is the established pattern (see the
    # WAF branch that lowers discovery_max_requests the same way).
    if getattr(args, "aggressive", False):
        deep, active, surface_scan, skip_slow = True, True, True, False
        setattr(args, "headless", True)  # deeper SPA surface
        ctx.settings.jsrecon_aggressive_secrets = True  # generic + entropy secret scan
        ctx.settings.network_scan_staging = True        # active infra/datastore probes
        ctx.settings.scope_unrestricted = True          # owner infra: no allowlist friction
        ctx.settings.aggressive_ports = True            # extended ~110-port datastore/admin sweep
        ctx.settings.sqlmap_level = 5                   # max SQLi test depth
        ctx.settings.sqlmap_risk = 3                    # max SQLi payload risk
        ctx.settings.deep_scan_budget = max(
            int(getattr(ctx.settings, "deep_scan_budget", 0) or 0), 2400)
        if int(getattr(ctx.settings, "max_fanout_hosts", 0) or 0) < 8:
            ctx.settings.max_fanout_hosts = 8  # reach more dev/staging mirrors
        _progress(
            "AGGRESSIVE (owner) mode: active+staging, no-scope, headless, aggressive+"
            "entropy secrets, extended port sweep (~110), sqlmap level5/risk3, host "
            f"fan-out (8), budget {ctx.settings.deep_scan_budget}s. "
            "Ensure you own/are authorized for this target."
        )
        # The decisive account-takeover detectors (stored-XSS-cross-role, blind SSRF,
        # reset-poisoning) confirm via an out-of-band callback and SKIP without an
        # OAST collector. In max-recall mode that silent skip is the single biggest
        # blind spot, so warn loudly rather than let those crits go untested.
        if not (ctx.settings.oast_enabled and ctx.settings.oast_server_url):
            _progress(
                "  ⚠ No OAST collector configured (VULNSCAN_OAST_ENABLED / "
                "VULNSCAN_OAST_SERVER_URL) — stored-XSS-cross-role, blind SSRF and "
                "reset-poisoning takeover checks will SKIP. Point at a self-hosted "
                "interactsh to actually test those crits."
            )

    scope_token = _pick_scope_token(ctx)
    if not scope_token:
        return _err_out("No VULNSCAN_SCOPE_TOKENS configured.", reason="no_scope_tokens")

    host = ctx.scope_guard._extract_host(target)
    added = _auto_add_to_allowlist(ctx, host)
    if added:
        _progress(f"Auto-added {host} to allowlist.")

    try:
        parsed = ctx.scope_guard.validate(target, scope_token, actor="scan")
    except ScopeError as exc:
        return _err_out(str(exc), reason="scope_rejected")

    scanners = [
        s.name for s in blanket_scanners()
        if not (skip_slow and s.name in _SLOW)
    ] + [DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER]

    role = getattr(args, "role", None)
    auth = None
    if role:
        if not ctx.role_manager.has_role(role):
            return _err_out(f"Unknown role '{role}'.", reason="unknown_role")
        try:
            session = await ctx.role_manager.get_session(role)
            auth = session.as_scan_auth()
        except AuthError as exc:
            return _err_out(f"Auth failed for '{role}': {exc}", reason="auth_failed")

    katana_options = _katana_options(args)
    if katana_options.get("katana", {}).get("headless"):
        _progress("katana: headless DOM crawl enabled (deeper SPA surface).")

    # Early WAF probe: detect tarpitting WAF BEFORE launching scanners so we can
    # drop heavy HTTP flood tools and throttle the crawler. Read-only, ≤2 requests.
    from .wafdetect import detect_waf as _detect_waf_fn
    try:
        waf_fp = await _detect_waf_fn(parsed.raw)
    except Exception:
        waf_fp = None
    scanner_options = dict(katana_options)
    if waf_fp and waf_fp.present and waf_fp.tarpit:
        # WAF will ban us after a few dozen requests. Drop every scanner that
        # hammers the host with HTTP and keep only the WAF-immune ones:
        #   subfinder  — DNS, never touches the WAF
        #   discovery  — crawls HTML; throttled to ≤10 reqs with 1s delay
        #   jsrecon    — fetches homepage + JS bundles (~4 reqs, high value)
        #   httpx      — 1 request for tech fingerprint
        #   katana     — headless crawl; may handle JS challenges
        #   exposure   — host-level probes (TLS, headers)
        _WAF_BANNED = frozenset({"nuclei", "dalfox", "sqlmap", "ffuf", "schemathesis", "naabu", "zap", "zap-full", "zap-api"})
        before = len(scanners)
        scanners = [s for s in scanners if s not in _WAF_BANNED]
        _progress(
            f"⚠ WAF detected: {waf_fp.vendor} (tarpit). "
            f"Dropped {before - len(scanners)} heavy HTTP scanners "
            f"({', '.join(sorted(_WAF_BANNED & set(scanners) | _WAF_BANNED))}). "
            f"Keeping {len(scanners)} WAF-safe scanners."
        )
        # Throttle the crawler: 10 pages max, 1s delay, so it fetches seed + a
        # few links without triggering a ban. The real surface comes from jsrecon
        # (JS bundles) and katana (headless).
        ctx.settings.discovery_max_requests = 10
        ctx.settings.discovery_delay = 1.0
        scanner_options["_waf"] = {
            "vendor": waf_fp.vendor, "tarpit": waf_fp.tarpit,
        }
    elif waf_fp and waf_fp.present:
        _progress(f"WAF detected: {waf_fp.vendor} (non-tarpit). Proceeding normally.")
        scanner_options["_waf"] = {
            "vendor": waf_fp.vendor, "tarpit": False,
        }

    # A present WAF/JS-challenge tarpits katana's static crawl → 0-1 endpoints; render
    # the DOM headlessly so it clears the challenge and maps the real surface (the WAF
    # branches above already assume this). setdefault keeps an explicit --headless flag.
    if waf_fp and waf_fp.present and "katana" in scanners:
        if not scanner_options.setdefault("katana", {}).get("headless"):
            scanner_options["katana"]["headless"] = True
            _progress("katana: headless DOM crawl enabled (WAF/JS-challenge present).")

    # Provision each surviving scanner's derivable defaults (naabu's curated ports)
    # so port-recon runs instead of erroring on a missing 'ports'.
    for _name, _opts in blanket_scanner_options(scanners).items():
        scanner_options.setdefault(_name, {}).update(_opts)

    _progress(f"Starting surface scan on {parsed.raw} ({len(scanners)} scanners) ...")
    job = ctx.job_manager.start_job(parsed.raw, scanners, auth=auth,
                                    scanner_options=scanner_options,
                                    job_id=getattr(args, "bg_job_id", "") or None)

    # Wait only for discovery to build the endpoint map, then launch deep
    # scan concurrently while nuclei/subfinder are still running.
    await _await_discovery(ctx, job)

    deep_task: asyncio.Task | None = None
    deep_summary: dict = {}
    try:
        if deep:
            _progress("Discovery ready — starting deep critical-detector chain in parallel ...")

            # Checkpoint every completed stage to disk. Without this the job (and all
            # deep findings attached to it) lived only in memory until the final
            # _save_job below — so a scan killed mid-run (WAF-tarpit timeout, detached
            # --bg worker reaped, Ctrl-C) lost the ENTIRE deep pass. Now each stage's
            # findings + a partial summary land on disk as they complete, so
            # `leo status` / `leo results` see whatever ran.
            def _checkpoint(partial: dict) -> None:
                _save_deep_summary(ctx.work_dir, job.job_id, partial)
                _save_job(ctx.work_dir, job)

            deep_task = asyncio.create_task(
                run_deep_scan(
                    job=job,
                    job_manager=ctx.job_manager,
                    role_manager=ctx.role_manager,
                    access_control_agent=ctx.access_control_agent,
                    bola_agent=ctx.bola_agent,
                    settings=ctx.settings,
                    active=active,
                    auto_provision=getattr(args, "aggressive", False),
                    surface_scan=surface_scan,
                    on_progress=_checkpoint,
                )
            )

        await _await_job(ctx, job)

        _save_job(ctx.work_dir, job)
        _save_endpoint_map(ctx.work_dir, job.job_id, ctx.job_manager.get_endpoint_map(job.job_id))
        _save_js_recon(ctx.work_dir, job.job_id, ctx.job_manager.get_js_recon(job.job_id))

        if deep_task is not None:
            deep_summary = await deep_task
            _save_deep_summary(ctx.work_dir, job.job_id, deep_summary)
            _save_job(ctx.work_dir, job)
    finally:
        # Never leave the deep-scan task pending (e.g. on Ctrl-C between launch
        # and the await above) — cancel and drain it cleanly.
        if deep_task is not None and not deep_task.done():
            deep_task.cancel()
            await asyncio.gather(deep_task, return_exceptions=True)

    total = len(job.all_findings())
    _progress(f"Done. job_id={job.job_id}  findings={total}")

    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "total_findings": total,
        "scanners_run": len(scanners),
        "deep": deep_summary or None,
    }


async def cmd_quick(args) -> dict:
    from .auth import AuthError
    from .deepscan import run_deep_scan
    from .discovery import DISCOVERY_SCANNER
    from .exposure import EXPOSURE_SCANNER
    from .jsrecon import JSRECON_SCANNER
    from .models import JobStatus
    from .scanners import blanket_scanner_options, blanket_scanners
    from .scope_guard import ScopeError

    _SLOW = frozenset({"nuclei", "sqlmap", "dalfox", "ffuf", "schemathesis", "zap", "zap-full", "zap-api"})

    ctx = _build_ctx(**_evasion_kwargs(args))
    target = args.target

    scope_token = _pick_scope_token(ctx)
    if not scope_token:
        return _err_out("No VULNSCAN_SCOPE_TOKENS configured.", reason="no_scope_tokens")

    host = ctx.scope_guard._extract_host(target)
    _auto_add_to_allowlist(ctx, host)

    try:
        parsed = ctx.scope_guard.validate(target, scope_token, actor="quick_scan")
    except ScopeError as exc:
        return _err_out(str(exc), reason="scope_rejected")

    scanners = [
        s.name for s in blanket_scanners() if s.name not in _SLOW
    ] + [DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER]

    role = getattr(args, "role", None)
    auth = None
    if role:
        try:
            session = await ctx.role_manager.get_session(role)
            auth = session.as_scan_auth()
        except AuthError as exc:
            return _err_out(f"Auth failed for '{role}': {exc}", reason="auth_failed")

    # WAF probe — quick mode already skips heavy scanners but still needs to
    # throttle the crawler so it doesn't burn 200 requests into a ban.
    from .wafdetect import detect_waf as _detect_waf_fn
    try:
        waf_fp = await _detect_waf_fn(parsed.raw)
    except Exception:
        waf_fp = None
    scanner_options = _katana_options(args)
    if waf_fp and waf_fp.present and waf_fp.tarpit:
        _progress(f"⚠ WAF detected: {waf_fp.vendor} (tarpit). Throttling crawler.")
        ctx.settings.discovery_max_requests = 10
        ctx.settings.discovery_delay = 1.0
        scanner_options["_waf"] = {"vendor": waf_fp.vendor, "tarpit": True}

    for _name, _opts in blanket_scanner_options(scanners).items():
        scanner_options.setdefault(_name, {}).update(_opts)

    _progress(f"Quick scan on {parsed.raw} ({len(scanners)} fast scanners) ...")
    job = ctx.job_manager.start_job(parsed.raw, scanners, auth=auth,
                                    scanner_options=scanner_options)
    await _await_job(ctx, job)

    _save_job(ctx.work_dir, job)
    _save_endpoint_map(ctx.work_dir, job.job_id, ctx.job_manager.get_endpoint_map(job.job_id))
    _save_js_recon(ctx.work_dir, job.job_id, ctx.job_manager.get_js_recon(job.job_id))

    deep_summary: dict = {}
    if job.status == JobStatus.DONE:
        _progress("Running unauth-critical deep pass ...")
        deep_summary = await run_deep_scan(
            job=job,
            job_manager=ctx.job_manager,
            role_manager=ctx.role_manager,
            access_control_agent=ctx.access_control_agent,
            bola_agent=ctx.bola_agent,
            settings=ctx.settings,
            active=False,
            surface_scan=False,
        )
        _save_deep_summary(ctx.work_dir, job.job_id, deep_summary)
        _save_job(ctx.work_dir, job)

    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "total_findings": len(job.all_findings()),
        "deep": deep_summary or None,
    }
