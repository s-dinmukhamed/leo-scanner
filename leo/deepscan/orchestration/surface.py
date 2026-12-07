"""Surface expansion and deferred high-volume surface checks."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from ...discovery.models import Endpoint, endpoint_key, merge_endpoints
from ...models import Finding
from .contracts import SurfaceResult
from .persistence import persist_early
from .preparation import DeepScanContext


async def expand_surface(*, context: DeepScanContext, target_roles: list[str], active: bool,
                         surface_scan: bool,
                         dependencies: SimpleNamespace) -> SurfaceResult:
    job = context.job
    job_manager = context.job_manager
    role_manager = context.role_manager
    settings = context.settings
    endpoint_map = context.endpoint_map
    timeout = context.timeout
    work_dir = context.work_dir
    stages = context.stages
    deep_findings = context.deep_findings
    _emit_progress = context.emit_progress
    deps = dependencies
    logger = deps.logger
    # 0c) Surface EXPANSION (Gap 1 + Gap 4): fold the OpenAPI/Swagger spec's routes and
    #     any sibling in-scope hosts disclosed in JS config objects into the EndpointMap
    #     BEFORE any detector runs, so the surface scanners, access_control, BOLA, IDOR,
    #     unauth-write, sub-resource, webhook and cross-host stages all test the documented
    #     POST/PATCH/DELETE routes and sibling hosts — not just what the crawler linked.
    def _merge_endpoints(new_eps: list[Endpoint]) -> int:
        existing = {endpoint_key(ep, endpoint_map.base_url) for ep in endpoint_map.endpoints}
        incoming = {endpoint_key(ep, endpoint_map.base_url) for ep in new_eps}
        endpoint_map.endpoints = merge_endpoints(
            [*endpoint_map.endpoints, *new_eps], base_url=endpoint_map.base_url,
        )
        return len(incoming - existing)

    def _persist_early(scanner: str, category: str,
                       findings: list[Finding], summary: str) -> None:
        persist_early(
            job=job, scanner=scanner, category=category, findings=findings,
            summary=summary, deep_findings=deep_findings,
            replace_results=deps._replace_results,
            scanner_result=deps.ScannerResult, scanner_status=deps.ScannerStatus,
        )

    # 0c) Passive-recon stages — run in parallel.
    #     All six are pure network I/O with no cross-dependencies: cert_san +
    #     passive_dns only need the job target; the four endpoint-map readers
    #     (openapi, js-config, robots.txt, admin-panel) need only the base URL
    #     from the already-crawled endpoint_map, not each other's merged output.
    #     _merge_endpoints / _persist_early are called synchronously after gather —
    #     asyncio is single-threaded so the appends are race-free (no await inside
    #     those helpers).

    async def _par_openapi():
        f, s, e = await deps._openapi_ingest(endpoint_map)
        return ("openapi_autodiscovery", "exposure", f, s, e,
                f"{len(f)} OpenAPI spec finding(s)", "routes_merged")

    async def _par_js_config():
        js_result = job_manager.get_js_recon(job.job_id) if job_manager else None
        f, s, e = await deps._stage_js_config_hosts(
            job, endpoint_map, js_result=js_result,
        )
        return ("js_config_hosts", "exposure", f, s, e,
                f"{len(f)} JS-config host disclosure(s)", "hosts_merged")

    async def _par_cert_san():
        f, s = await deps._stage_cert_san(
            job, is_allowed=lambda url: _source_scope_allowed(url, "cert_san_recon"),
        )
        return ("cert_san", "recon", f, s, [],
                f"{s.get('in_scope_hosts', 0)} in-scope host(s) from TLS SAN", None)

    async def _par_passive_dns():
        f, s = await deps._stage_passive_subdomains(
            job, is_allowed=lambda url: _source_scope_allowed(url, "passive_dns_recon"),
        )
        return ("passive_dns", "recon", f, s, [],
                f"{s.get('new_in_scope_hosts', 0)} new in-scope host(s) from passive DNS", None)

    def _source_scope_allowed(url, actor):
        if job_manager is None:
            return False
        try:
            from ...scope_guard import ScopeGuard
            ScopeGuard(settings).validate(
                url, settings.scope_token, actor=actor,
            )
            return True
        except Exception:
            return False

    async def _par_robots_txt():
        def _robots_allowed(url):
            return _source_scope_allowed(url, "robots_sitemap_recon")

        f, s, e = await deps._robots_txt_recon(
            endpoint_map, is_allowed=_robots_allowed,
        )
        return ("robots_txt_recon", "exposure", f, s, e,
                f"{len(f)} robots.txt path disclosure(s)", "routes_merged")

    async def _par_admin_panels():
        f, s, e = await deps._admin_panel_discovery(job, endpoint_map)
        return ("admin_panel_discovery", "broken-access-control", f, s, e,
                f"{len(f)} admin-panel finding(s)", "routes_merged")

    async def _par_historical():
        f, s, e = await deps._historical_urls(
            endpoint_map,
            is_allowed=lambda url: _source_scope_allowed(url, "historical_archive_recon"),
        )
        return ("historical_urls", "recon", f, s, e,
                f"{s.get('recovered', 0)} historical URL(s) recovered", "routes_merged")

    async def _par_wordlist():
        f, s, wl = await deps._stage_wordlist_builder(job, endpoint_map)
        return ("wordlist_builder", "recon", f, s, [],
                f"{s.get('words', 0)} target-specific words built", None, wl)

    async def _par_sibling_domains():
        f, s = await deps._stage_sibling_domains(
            job, is_allowed=lambda url: _source_scope_allowed(url, "sibling_dns_probe"),
            endpoint_map=endpoint_map,
        )
        return ("sibling_domains", "recon", f, s, [],
                f"{s.get('sibling_domains', 0)} sibling apex domain(s) discovered", None)

    _passive_stage_names = (
        "openapi_autodiscovery", "js_config_hosts", "cert_san", "passive_dns",
        "robots_txt", "admin_panels", "historical", "wordlist_builder",
        "sibling_domains",
    )
    _passive_results = await asyncio.gather(
        _par_openapi(), _par_js_config(), _par_cert_san(),
        _par_passive_dns(), _par_robots_txt(), _par_admin_panels(),
        _par_historical(), _par_wordlist(), _par_sibling_domains(),
        return_exceptions=True,
    )
    _target_wordlist: list[str] = []  # collected from wordlist_builder for downstream use
    for _stage_name, _pr in zip(_passive_stage_names, _passive_results):
        if isinstance(_pr, BaseException):
            logger.error("deep_scan: passive-recon stage raised: %s", _pr)
            stages[_stage_name] = {
                "ok": False, "status": "failed", "error": str(_pr),
            }
            continue
        # wordlist_builder returns an extra element (the wordlist itself).
        if len(_pr) == 8:
            _pr_name, _pr_cat, _pr_findings, _pr_stats, _pr_eps, _pr_summary, _pr_merge_key, _pr_wl = _pr
            _target_wordlist = _pr_wl or []
        else:
            _pr_name, _pr_cat, _pr_findings, _pr_stats, _pr_eps, _pr_summary, _pr_merge_key = _pr
        try:
            if (_pr_name in {"robots_txt_recon", "historical_urls"}
                    and _pr_eps and job_manager is not None):
                queue = job_manager.continuation_queue(job.job_id)
                continuation_rows = []
                for endpoint in _pr_eps:
                    for observation in endpoint.observations:
                        url = observation.resolved_url or ""
                        if not url:
                            continue
                        if not _source_scope_allowed(url, f"{_pr_name}_continuation"):
                            continuation_rows.append({"url": url, "status": "blocked",
                                                      "reason": "scope_not_allowed"})
                            continue
                        task, added = queue.enqueue(
                            action="page", object_ref=url,
                            input_version=observation.evidence_ref or _pr_name,
                            collector=_pr_name, host_key=endpoint.host or "",
                            request_mode="fetch",
                        )
                        # The source supplies a URL but no safe request contract. Persist
                        # the continuation and its stop reason; do not automatically replay
                        # a potentially state-changing or semantically unknown GET.
                        if task.state.value == "pending":
                            queue.defer(task.task_id, "route_method_unknown_requires_review")
                        elif task.state.value == "completed":
                            continuation_rows.append({"url": url, "status": "already_completed",
                                                      "reason": None, "added": False})
                            continue
                        continuation_rows.append({
                            "url": url, "status": task.state.value,
                            "reason": task.stop_reason,
                            "added": added,
                        })
                _pr_stats["continuations"] = continuation_rows
            if _pr_eps and _pr_merge_key:
                _pr_stats[_pr_merge_key] = _merge_endpoints(_pr_eps)
            _persist_early(_pr_name, _pr_cat, _pr_findings, _pr_summary)
            stages[_pr_name] = _pr_stats
        except Exception as _pr_exc:
            logger.exception("deep_scan: passive-recon post-processing failed for %s", _pr_name)
            stages[_pr_name] = {"ok": False, "error": str(_pr_exc)}

    # 0c-rsub) Recursive L3+ subdomain brute force: runs AFTER passive-recon gather so it
    #     can use the target-specific wordlist and the full discovered host set.
    try:
        _rsub_f, _rsub_s = await deps._stage_recursive_subdomains(job, _target_wordlist)
        _persist_early("recursive_subdomains", "recon", _rsub_f,
                       f"{_rsub_s.get('discovered', 0)} deep subdomain(s) discovered")
        stages["recursive_subdomains"] = _rsub_s
    except Exception:
        logger.exception("deep_scan: recursive subdomain brute failed for %s", job.job_id)
        stages["recursive_subdomains"] = {"ok": False, "error": "recursive subdomain brute failed"}

    # 0c-avh) ASN-wide vhost discovery: maps the org's full IP space and brute forces
    #     Host headers to find hidden vhosts (dev/staging/admin mirrors behind no WAF).
    #     Runs after wordlist builder so it can use the target-specific wordlist.
    try:
        _avh_f, _avh_s = await deps._stage_asn_vhost_hunt(job, _target_wordlist)
        _persist_early("asn_vhost_hunt", "recon", _avh_f,
                       f"{_avh_s.get('unique_vhosts', 0)} hidden vhost(s) via ASN hunt")
        stages["asn_vhost_hunt"] = _avh_s
    except Exception:
        logger.exception("deep_scan: ASN vhost hunt failed for %s", job.job_id)
        stages["asn_vhost_hunt"] = {"ok": False, "error": "ASN vhost hunt failed"}

    # 0c-dork) Multi-engine dorking: Bing/Yandex/DuckDuckGo/Google surface domains and
    #     pages that single-engine dorking misses. Runs after passive-recon gather.
    try:
        _dork_f, _dork_s = await deps._stage_multi_engine_dorking(job)
        _persist_early("multi_engine_dorking", "recon", _dork_f,
                       f"{_dork_s.get('new_hosts', 0)} new host(s) via dorking, "
                       f"{_dork_s.get('interesting_urls', 0)} URL(s)")
        stages["multi_engine_dorking"] = _dork_s
    except Exception:
        logger.exception("deep_scan: multi-engine dorking failed for %s", job.job_id)
        stages["multi_engine_dorking"] = {"ok": False, "error": "multi-engine dorking failed"}

    # 0c-apk) APK/mobile build artifact recon: find app store presence, check for old
    #     versions on APKPure/APKMirror, scan JS bundles for leaked secrets.
    try:
        _apk_f, _apk_s = await deps._stage_apk_recon(job)
        _persist_early("apk_recon", "recon", _apk_f,
                       f"{_apk_s.get('apps_found', 0)} app(s) found, "
                       f"{_apk_s.get('findings', 0)} finding(s)")
        stages["apk_recon"] = _apk_s
    except Exception:
        logger.exception("deep_scan: APK recon failed for %s", job.job_id)
        stages["apk_recon"] = {"ok": False, "error": "APK recon failed"}

    # 0c-loop) Recon feedback loop: modules feed each other cyclically until convergence.
    #     Runs AFTER all individual recon stages so it can extend their combined surface.
    #     Discovers hosts/paths that only appear on iteration 3-4 of the cycle.
    try:
        _loop_f, _loop_s = await deps._stage_recon_loop(
            job, _target_wordlist, job_manager=job_manager,
        )
        _persist_early("recon_loop", "recon", _loop_f,
                       f"loop: {_loop_s.get('iterations_run', 0)} iters, "
                       f"+{_loop_s.get('loop_only_hosts', 0)} host(s)")
        stages["recon_loop"] = _loop_s
    except Exception:
        logger.exception("deep_scan: recon feedback loop failed for %s", job.job_id)
        stages["recon_loop"] = {"ok": False, "error": "recon feedback loop failed"}

    # 0c-jsr) Authed JS re-fetch: the anonymous jsrecon (pre-deep-scan) could not pull the
    #     admin lazy-chunks / source maps a modern SPA serves only to a logged-in (often
    #     admin) session. Re-run it as the highest-priv role and fold the DELTA into the
    #     surface BEFORE object-URL seeding + the authz stages, so they probe the admin
    #     /api/* surface too. New admin-bundle secrets are emitted. target_roles-gated.
    if target_roles:
        try:
            _jr_anon = job_manager.get_js_recon(job.job_id)
            _jr_eps, _jr_secs, _jr_stats = await deps._stage_authed_jsrecon(
                job, endpoint_map, role_manager, target_roles, settings, _jr_anon,
                job_manager=job_manager,
            )
            if _jr_eps:
                _jr_stats["routes_merged"] = _merge_endpoints(_jr_eps)
            if _jr_secs:
                deep_findings.extend(_jr_secs)
            stages["authed_jsrecon"] = _jr_stats
        except Exception:  # defensive: authed jsrecon must never abort the pass
            logger.exception("deep_scan: authed jsrecon failed for %s", job.job_id)
            stages["authed_jsrecon"] = {"ok": False, "error": "authed jsrecon failed"}
    else:
        stages["authed_jsrecon"] = {"ok": True, "skipped": "no authenticated identity"}

    # 0c-seed) Object-URL surface seeding (BUG-1): now that the surface holds the
    #     object-templated routes (openapi/authed-recrawl) and we hold session(s),
    #     resolve each identity's REAL owned-object URLs and fold them in BEFORE the
    #     authz stages — so access_control/bola/idor_sweep probe `/users/v1/<userB>`
    #     (a real cross-user victim) instead of the placeholder `/users/v1/1`.
    role_own_ids: dict[str, list[str]] = {}
    if target_roles:
        try:
            seed_eps, seed_stats = await deps._seed_owned_object_urls(
                role_manager, target_roles, endpoint_map, timeout, raw_ids_out=role_own_ids,
            )
            seed_stats["routes_merged"] = _merge_endpoints(seed_eps)
            stages["object_url_seeding"] = seed_stats
        except Exception as exc:  # defensive: seeding must never abort the chain
            logger.exception("deep_scan: object-URL seeding failed for %s", job.job_id)
            stages["object_url_seeding"] = {"ok": False, "error": str(exc)}
    else:
        stages["object_url_seeding"] = {
            "ok": True, "skipped": "no authenticated identity", "seeded": 0,
        }

    # 0b) Surface criticals — template + injection scanners over the FULL discovered
    #    surface (the homepage-only scan in the job misses everything on deep paths).
    #    Role-free: this is how SQLi / RCE / exposed-admin / CVE criticals are found
    #    without any login or IDOR.
    all_urls, param_urls = deps._surface_urls(endpoint_map)
    # Surface multiplier: mine hidden GET params and fold them into the
    # parameterized surface so the injection/SSRF detectors below test sinks the
    # crawler never linked to. Read-only GET; bounded. Never aborts the chain.
    try:
        mined_param_urls, mined_ssrf_candidates = await deps._mine_param_surface(endpoint_map)
    except Exception:  # defensive: mining must never abort the deep pass
        logger.exception("deep_scan: param mining stage failed for %s", job.job_id)
        mined_param_urls, mined_ssrf_candidates = [], []
    if mined_param_urls:
        param_urls = list(dict.fromkeys(param_urls + mined_param_urls))[:deps._MAX_SURFACE_URLS]
    stages["paramminer"] = {
        "ok": True,
        "mined_param_urls": len(mined_param_urls),
        "mined_ssrf_candidates": len(mined_ssrf_candidates),
    }
    # WAF-aware Nuclei: flooding all ~6000 templates at a host behind a tarpitting
    # WAF (Qrator/ServicePipe/NGENIX/Cloudflare/...) burns the entire timeout for ~0
    # findings — the WAF rate-limits/challenges the flood. Probe once; behind a WAF,
    # switch to targeted high-value tags at a low rate and drop the -dast flood (the
    # WAF-immune detectors — takeover, JS-secret validation — carry the load instead).
    waf_fp = await deps._detect_waf(endpoint_map.base_url)
    stages["waf"] = {
        "ok": True, "present": waf_fp.present, "vendor": waf_fp.vendor,
        "tarpit": waf_fp.tarpit, "evidence": waf_fp.evidence[:3],
    }
    # Loud active scanners (nuclei/dalfox/sqlmap/SSTI/ffuf). DEFINED here but invoked
    # LAST — see the `await _surface_flood()` call after host_fanout. Running the flood
    # early gets the scanner IP WAF-banned, which then blinds the authed re-crawl, the
    # cheap internal-client probes (security_headers/xmlrpc/js_config) and the authz
    # stages that must reach the target first. Deferring it keeps all of those on a
    # clean IP; the flood pays the ban only once everything reachability-sensitive ran.
    async def _surface_flood() -> None:
        # Ban-aware gate: if the apex is WAF-fronted and now tarpits/429s our probe, the
        # scanner is already IP-banned — the loud flood would find nothing and only deepen
        # the ban. Skip it. The flood is deliberately last, so nothing reachability-sensitive
        # is lost by skipping; the operator gets a clear "banned, rerun with --proxy" signal.
        if getattr(waf_fp, "present", False) and await deps._apex_banned(job.target):
            stages["surface_scan"] = {
                "ok": True,
                "skipped": ("apex IP-ban detected before flood — loud scan skipped "
                            "(rerun with --proxy or after a cooldown)"),
                "ban_detected": True, "findings": 0,
            }
            return
        surface_stage: dict = {}
        # P0-B (BUG-2): carry the first authenticated identity's live session into
        # every active scanner. Without it, behind-login injectable pages 302→login
        # and the whole injection class (sqlmap/dalfox/webinject/nuclei -dast) goes
        # dark — DVWA's flagship SQLi/LFI is the canonical case.
        flood_auth: dict = {}
        if target_roles:
            try:
                _auth = (await role_manager.get_session(target_roles[0])).as_scan_auth()
                if _auth.cookies or _auth.headers:
                    flood_auth = {
                        "auth_cookies": dict(_auth.cookies),
                        "auth_headers": dict(_auth.headers),
                    }
            except Exception:  # a session load failure must not abort the flood
                logger.warning("deep_scan: surface flood could not load session auth")
        surface_stage["authenticated"] = bool(flood_auth)
        # Each flood tool is an independent OS process (nuclei/dalfox/sqlmap/ffuf) or
        # in-process engine (webinject); none shares mutable state until the apply step
        # below. Run them CONCURRENTLY so this stage costs max(tool) instead of
        # sum(tool) — the dominant wall-clock term of a deep scan. This is the LAST deep
        # stage, so the higher peak load can at worst WAF-ban the flood's own IP; every
        # reachability-sensitive stage already ran on a clean IP. Set
        # settings.surface_flood_parallel=False to serialise if a target tarpits under
        # concurrent load.
        #
        # Every task returns (key, stage|None, findings, replace|None); the side effects
        # (surface_stage / _replace_results / deep_findings) are applied AFTER the gather
        # in a FIXED order, so the report is identical regardless of finish order.
        async def _flood_nuclei():
            # Nuclei templates over every discovered path (passive; +active value fuzzing
            # unless a tarpitting WAF makes it pointless — then targeted tags). The 'fast'
            # profile (surface_scan=False) skips the template flood entirely.
            if not surface_scan:
                return ("nuclei", {"ok": True, "skipped": "fast profile (surface_scan off)"}, [], None)
            findings, stage = await deps._run_surface_scanner(
                "nuclei", base_url=endpoint_map.base_url, urls=all_urls,
                work_dir=work_dir, timeout=timeout, label="nuclei",
                severity="medium,high,critical", **flood_auth,
                **waf_fp.nuclei_options(active, automatic=deps._nuclei_automatic(settings, waf_fp)),
            )
            replace = None
            if findings:
                replace = deps.ScannerResult(
                    scanner="deep:nuclei", category="dast", status=deps.ScannerStatus.DONE,
                    findings=findings,
                    summary=f"{len(findings)} finding(s) over {len(all_urls)} "
                            f"discovered URL(s){' (active -dast)' if active else ''}",
                )
            return ("nuclei", stage, findings, replace)

        async def _flood_dalfox():
            # Active XSS over the parameterized surface (payload-sending → active only).
            if not (active and surface_scan):
                return ("dalfox", None, [], None)
            findings, stage = await deps._run_surface_scanner(
                "dalfox", base_url=endpoint_map.base_url, urls=param_urls,
                work_dir=work_dir, timeout=timeout, label="dalfox", **flood_auth,
            )
            replace = None
            if findings:
                replace = deps.ScannerResult(
                    scanner="deep:dalfox", category="dast", status=deps.ScannerStatus.DONE,
                    findings=findings,
                    summary=f"{len(findings)} XSS finding(s) over "
                            f"{len(param_urls)} parameterized URL(s)",
                )
            return ("dalfox", stage, findings, replace)

        async def _flood_sqlmap():
            # sqlmap over a tight slice of the parameterized surface (self-confirming
            # boolean/time/union SQLi — its own differential is the low-FP oracle).
            # level/risk default to 1/1 (minimal footprint, unchanged); raise
            # settings.sqlmap_level (2-5) / sqlmap_risk (2-3) on an authorized staging
            # target to reach header/cookie/second-order SQLi the shallow default misses.
            if not (active and surface_scan):
                return ("sqlmap", None, [], None)
            # High-confidence DBMS hint from the platform fingerprint (Supabase/Hasura/
            # PostgREST→postgresql, PocketBase→sqlite) skips sqlmap's wrong-engine
            # detection passes. None for unknown/multi-DB platforms (build_command drops
            # a falsy --dbms), so a wrong guess never suppresses a real finding.
            findings, stage = await deps._run_surface_scanner(
                "sqlmap", base_url=endpoint_map.base_url, urls=param_urls[:deps._MAX_SQLMAP_URLS],
                work_dir=work_dir, timeout=timeout, label="sqlmap",
                level=int(getattr(settings, "sqlmap_level", 1) or 1),
                risk=int(getattr(settings, "sqlmap_risk", 1) or 1),
                dbms=deps._dbms_hint(job),
                **flood_auth,
            )
            replace = None
            if findings:
                replace = deps.ScannerResult(
                    scanner="deep:sqlmap", category="dast", status=deps.ScannerStatus.DONE,
                    findings=findings,
                    summary=f"{len(findings)} SQLi finding(s) over "
                            f"{min(len(param_urls), deps._MAX_SQLMAP_URLS)} parameterized URL(s)",
                )
            return ("sqlmap", stage, findings, replace)

        async def _flood_webinject():
            # SSTI / LFI over the parameterized surface (deterministic math/content oracle:
            # {{a*b}}→product, ../etc/passwd→root:…:0:0). In-process; never aborts the chain.
            if not (active and surface_scan):
                return ("webinject", None, [], None)
            try:
                webinject_report = await deps.WebInjectScanner().run(
                    job.job_id, endpoint_map.base_url, param_urls,
                    auth_cookies=flood_auth.get("auth_cookies"),
                    auth_headers=flood_auth.get("auth_headers"),
                )
                findings = list(webinject_report.findings)
                stage = {
                    "ok": True, "findings": len(findings),
                    "urls_tested": webinject_report.urls_tested,
                    "requests": webinject_report.requests,
                }
            except Exception as exc:  # defensive: a payload run must not abort the chain
                logger.exception("deep_scan: webinject (SSTI/LFI) failed for %s", job.job_id)
                findings, stage = [], {"ok": False, "error": str(exc)}
            replace = None
            if findings:
                replace = deps.ScannerResult(
                    scanner="webinject", category="injection", status=deps.ScannerStatus.DONE,
                    findings=findings,
                    summary=f"{len(findings)} SSTI/LFI finding(s) over "
                            f"{len(param_urls)} parameterized URL(s)",
                )
            return ("webinject", stage, findings, replace)

        async def _flood_cmdinject():
            # Blind OS command injection over the parameterized surface (jitter-resistant
            # timing oracle: the response time must SCALE with the injected sleep value).
            # In-process; never aborts the chain.
            if not (active and surface_scan):
                return ("cmdinject", None, [], None)
            try:
                cmd_report = await deps.CmdInjectScanner().run(
                    job.job_id, endpoint_map.base_url, param_urls,
                    auth_cookies=flood_auth.get("auth_cookies"),
                    auth_headers=flood_auth.get("auth_headers"),
                )
                findings = list(cmd_report.findings)
                stage = {
                    "ok": True, "findings": len(findings),
                    "urls_tested": cmd_report.urls_tested,
                    "requests": cmd_report.requests,
                }
            except Exception as exc:  # defensive: a payload run must not abort the chain
                logger.exception("deep_scan: cmdinject failed for %s", job.job_id)
                findings, stage = [], {"ok": False, "error": str(exc)}
            replace = None
            if findings:
                replace = deps.ScannerResult(
                    scanner="cmdinject", category="injection", status=deps.ScannerStatus.DONE,
                    findings=findings,
                    summary=f"{len(findings)} blind command-injection finding(s) over "
                            f"{len(param_urls)} parameterized URL(s)",
                )
            return ("cmdinject", stage, findings, replace)

        async def _flood_ffuf():
            # ffuf content discovery — deferred out of the homepage job (loud directory
            # brute) so it runs here, against the apex. Native FUZZ interface, so it is
            # invoked directly rather than via _run_surface_scanner's targets-file path.
            if not surface_scan:
                return ("ffuf", None, [], None)
            try:
                ffuf_scanner = deps.get_scanner("ffuf")
                if not (ffuf_scanner.is_installed() and getattr(ffuf_scanner, "implemented", True)):
                    return ("ffuf", {"ok": True, "skipped": "ffuf not installed"}, [], None)
                ffuf_result = await ffuf_scanner.run(
                    target=endpoint_map.base_url, work_dir=work_dir, timeout=timeout,
                )
                findings = list(ffuf_result.findings)
                # BREADTH uncork: on a no-WAF target add a focused API-route brute with the
                # curated api-routes wordlist + one level of recursion — the default
                # common.txt/depth-0 pass finds directories, not the /api/v1/... surface where
                # the authz/BOLA bugs live. Gated by _wide_probe_allowed so it never floods a
                # WAF-fronted apex (that belongs on an origin-IP/dev vantage).
                if deps._wide_probe_allowed(waf_fp, settings):
                    try:
                        from ... import DATA_DIR as _DD
                        api_wl = _DD / "wordlists" / "api-routes.txt"
                        if api_wl.is_file():
                            api_res = await ffuf_scanner.run(
                                target=endpoint_map.base_url, work_dir=work_dir, timeout=timeout,
                                wordlist=str(api_wl), recursion=True, recursion_depth=1,
                            )
                            findings += list(api_res.findings)
                    except Exception:
                        logger.debug("deep_scan: ffuf api-route brute pass failed", exc_info=True)
                replace = None
                if findings:
                    replace = deps.ScannerResult(
                        scanner="deep:ffuf", category="discovery",
                        status=deps.ScannerStatus.DONE, findings=findings,
                        summary=f"{len(findings)} path(s) from ffuf content discovery",
                    )
                stage = {
                    "ok": ffuf_result.status != deps.ScannerStatus.FAILED,
                    "findings": len(findings),
                    "error": ffuf_result.error,
                }
                return ("ffuf", stage, findings, replace)
            except Exception as exc:  # defensive: ffuf must not abort the chain
                logger.exception("deep_scan: ffuf content discovery failed for %s", job.job_id)
                return ("ffuf", {"ok": False, "error": str(exc)}, [], None)

        _flood_tasks = [
            _flood_nuclei(), _flood_dalfox(), _flood_sqlmap(),
            _flood_webinject(), _flood_cmdinject(), _flood_ffuf(),
        ]
        if getattr(settings, "surface_flood_parallel", True):
            _flood_results = await asyncio.gather(*_flood_tasks)
        else:  # serialise (in canonical order) when a target tarpits under load
            _flood_results = [await _t for _t in _flood_tasks]

        # Apply side effects in canonical order — gather() preserves input order, so the
        # findings list / stage dict are built identically to the old serial version.
        for _key, _stage, _findings, _replace in _flood_results:
            if _stage is not None:
                surface_stage[_key] = _stage
            if _replace is not None:
                deps._replace_results(job, _replace.scanner, _replace)
            if _findings:
                deep_findings.extend(_findings)

        stages["surface_scan"] = surface_stage
        _emit_progress(deps._count_by_severity)


    # This locally expanded map is still the same canonical job surface. Persist
    # its additions through the common adapter and retain the named stage ledger.
    if hasattr(job_manager, "import_observations"):
        try:
            job_manager.import_observations(
                job.job_id, endpoint_map, stage="deepscan_surface",
                status={"ok": True, "status": "done", "endpoints": len(endpoint_map.endpoints)},
            )
        except Exception as exc:
            stages["deepscan_surface:observation_import"] = {
                "ok": False, "status": "failed", "error": str(exc),
            }
        if hasattr(job_manager, "_import_result_surface"):
            try:
                # Pull in host-origin observations emitted as recon findings too.
                job_manager._import_result_surface(job)
            except Exception as exc:
                stages["recon_findings:observation_import"] = {
                    "ok": False, "status": "failed", "error": str(exc),
                }
    if hasattr(job, "stages"):
        job.stages.update(stages)
        if hasattr(job_manager, "record_stage"):
            for stage_name, stage_status in stages.items():
                job_manager.record_stage(job.job_id, stage_name, stage_status)

    return SurfaceResult(
        endpoint_map=endpoint_map,
        all_urls=all_urls,
        param_urls=param_urls,
        mined_ssrf_candidates=mined_ssrf_candidates,
        waf_fp=waf_fp,
        surface_flood=_surface_flood,
        merge_endpoints=_merge_endpoints,
        role_own_ids=role_own_ids,
    )
