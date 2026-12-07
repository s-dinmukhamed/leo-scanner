"""Execution of detector stages after the authenticated surface is ready."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

from ...models import Finding
from .contracts import ExecutionResult, SurfaceResult
from .persistence import persist_stage
from .preparation import DeepScanContext

if TYPE_CHECKING:
    from ...access_control import AccessControlAgent
    from ...bola import BolaAgent


async def execute_detectors(*, context: DeepScanContext, target_roles: list[str], active: bool,
                            oast_client: object | None, host_fanout: bool,
                            access_control_agent: AccessControlAgent,
                            bola_agent: BolaAgent, surface: SurfaceResult,
                            dependencies: SimpleNamespace) -> ExecutionResult:
    job = context.job
    job_manager = context.job_manager
    role_manager = context.role_manager
    settings = context.settings
    endpoint_map = context.endpoint_map
    timeout = context.timeout
    work_dir = context.work_dir
    stages = context.stages
    deep_findings = context.deep_findings
    _ban_sentinel = context.ban_sentinel
    _deadline = context.deadline
    mined_ssrf_candidates = surface.mined_ssrf_candidates
    waf_fp = surface.waf_fp
    role_own_ids = surface.role_own_ids
    _surface_flood = surface.surface_flood
    _merge_endpoints = surface.merge_endpoints
    deps = dependencies
    _emit_progress = lambda: context.emit_progress(deps._count_by_severity)
    _past_deadline = context.past_deadline
    # 1) Broken access control (vertical + horizontal/IDOR). Runs even with zero
    #    roles: the anonymous principal alone surfaces the unauthenticated case —
    #    a privileged path (admin/internal/...) reachable with no credentials.
    #    Horizontal/IDOR still needs >=2 authenticated peers and self-skips.
    include_anonymous = getattr(settings, "access_control_include_anonymous", True)
    if target_roles or include_anonymous:
        try:
            report = await access_control_agent.run(endpoint_map, timeout=timeout)
            job_manager.set_access_control_report(job.job_id, report)
            deep_findings.extend(report.findings)
            stages["access_control"] = {
                "ok": True, "findings": len(report.findings),
                "anonymous_only": not target_roles,
            }
        except Exception as exc:  # defensive: one detector must not abort the chain
            deps.logger.exception("deep_scan: access_control failed for %s", job.job_id)
            stages["access_control"] = {"ok": False, "error": str(exc)}
    else:
        stages["access_control"] = {
            "ok": True, "skipped": "no roles and anonymous probing disabled", "findings": 0,
        }
    _emit_progress()

    # 2) Single-account BOLA per role (data the caller doesn't own).
    get_urls = [
        e.examples[0]
        for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ]
    bola_findings: list[Finding] = []
    bola_stage: dict = {"ok": True, "roles": {}}
    if target_roles and get_urls:
        for role in target_roles:
            try:
                rep = await bola_agent.run(
                    job.job_id, role, get_urls, endpoint_map.base_url, timeout=timeout
                )
                bola_findings.extend(rep.findings)
                bola_stage["roles"][role] = len(rep.findings)
            except deps.AuthError as exc:
                bola_stage["roles"][role] = f"auth_failed: {exc}"
            except Exception as exc:  # defensive
                deps.logger.exception("deep_scan: BOLA failed for role %s", role)
                bola_stage["roles"][role] = f"error: {exc}"
        if bola_findings:
            deps._replace_results(
                job, "bola",
                deps.ScannerResult(
                    scanner="bola", category="access-control",
                    status=deps.ScannerStatus.DONE, findings=bola_findings,
                    summary=f"{len(bola_findings)} BOLA finding(s) across "
                            f"{len(target_roles)} role(s)",
                ),
            )
        deep_findings.extend(bola_findings)
    else:
        bola_stage["skipped"] = "no roles or no GET surface"
    stages["bola"] = bola_stage
    _emit_progress()

    # 3) SSRF -> cloud metadata over URL-typed parameters (credential theft).
    candidates: list[tuple[str, str]] = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        for param in deps.url_param_candidates(url):
            candidates.append((url, param))
    # Fold in hidden params discovered by mining (the engine injects each param
    # into the URL itself, so a base path + param name is a valid candidate).
    candidates.extend(mined_ssrf_candidates)
    if candidates:
        ssrf_role = target_roles[0] if target_roles else "anonymous"
        try:
            result = await deps.SsrfMetadataScanner(role_manager, oast=oast_client).run(
                job.job_id, endpoint_map.base_url, candidates,
                role=ssrf_role, timeout=timeout,
            )
            if result.findings:
                deps._replace_results(
                    job, "ssrf_metadata",
                    deps.ScannerResult(
                        scanner="ssrf_metadata", category="ssrf",
                        status=deps.ScannerStatus.DONE, findings=result.findings,
                        summary=f"{len(result.findings)} SSRF->metadata finding(s)",
                    ),
                )
            deep_findings.extend(result.findings)
            stages["ssrf_metadata"] = {
                "ok": True, "candidates": len(candidates),
                "findings": len(result.findings),
            }
        except Exception as exc:  # defensive
            deps.logger.exception("deep_scan: SSRF failed for %s", job.job_id)
            stages["ssrf_metadata"] = {"ok": False, "error": str(exc)}
    else:
        stages["ssrf_metadata"] = {
            "ok": True, "skipped": "no URL-typed parameters", "findings": 0,
        }
    _emit_progress()

    # 5-9) Remaining critical-class detectors over the same surface/roles. Each is
    #     isolated (a crash/skip is recorded, the chain continues) and its findings are
    #     persisted as a ScannerResult so correlation / verification / the report /
    #     release-gate pick them up — the exact pattern stages 1-4 use.
    def _persist(scanner: str, category: str,
                 findings: list[Finding], summary: str) -> None:
        persist_stage(
            job=job, role_manager=role_manager, scanner=scanner, category=category,
            findings=findings, summary=summary, deep_findings=deep_findings,
            replace_results=deps._replace_results,
            scanner_result=deps.ScannerResult, scanner_status=deps.ScannerStatus,
        )

    # Backstop wall-clock ceiling for ONE stage. The subprocess layer already
    # hard-kills each scanner at its own timeout, and httpx calls carry their own;
    # this guards the pathological case where a stage wedges on an await that never
    # returns (a hung headless render, a tarpitted keep-alive) so it can never hang
    # the whole deep pass — which, now that the background deep task is held by a
    # strong reference (server._spawn_background), would otherwise leave the job
    # RUNNING forever instead of being GC-reaped. Generous so it never fires in
    # normal operation: a stage runs several bounded scanners, so allow a wide
    # multiple of the per-scanner timeout. ``settings.deep_stage_ceiling`` overrides
    # it (used by tests to force the guard).
    _stage_ceiling = (
        float(getattr(settings, "deep_stage_ceiling", 0) or 0)
        or max(int(timeout) * 4, 900)
    )

    async def _run_stage(name: str, category: str, coro) -> None:
        """Await a stage coroutine, persisting its findings and recording its status."""
        try:
            findings, stage = await deps.asyncio.wait_for(coro, _stage_ceiling)
        except deps.asyncio.TimeoutError:
            deps.logger.error(
                "deep_scan: %s exceeded stage ceiling %ss for %s — abandoned",
                name, _stage_ceiling, job.job_id,
            )
            stages[name] = {
                "ok": False,
                "untested": True,
                "error_class": deps.classify_error("timed out", deps.asyncio.TimeoutError()).value,
                "error": f"stage exceeded {_stage_ceiling}s wall-clock ceiling and "
                         "was abandoned (a hung detector must not stall the scan)",
            }
            _emit_progress()
            return
        except Exception as exc:  # defensive: a stage must never abort the chain
            deps.logger.exception("deep_scan: %s failed for %s", name, job.job_id)
            stages[name] = {
                "ok": False,
                "untested": True,
                "error_class": deps.classify_error(str(exc), exc).value,
                "error": str(exc),
            }
            _emit_progress()
            return
        stages[name] = stage
        _persist(name, category, findings, f"{len(findings)} {name} finding(s)")
        _emit_progress()

    # Early ban precheck (P0.3): probe the apex ONCE before the main request volume.
    # If it already 429s / times out, the scanner IP is throttled or hard-banned from
    # the first request — the "deep_scan returned 1 medium / 125 info for no visible
    # reason" failure, where the WAF banned us before any detector ran. Record it
    # loudly as its own stage + a coverage warning so a near-empty result is explained
    # rather than silent. NOT fatal: host_fanout hosts / a different egress may still
    # be reachable, so the scan continues.
    early_ban_warning: str | None = None
    if await deps._apex_banned(job.target):
        early_ban_warning = (
            "apex 429'd / timed out on a pre-scan probe — the scanner IP is likely "
            "rate-limited or WAF-banned from the first request, so perimeter/authz "
            "coverage on the apex will undercount. Re-run later, via a different egress "
            "IP, or import_session for the behind-login surface."
        )
        stages["ban_precheck"] = {"ok": True, "banned": True, "note": early_ban_warning}
        deps.logger.warning("deep_scan: apex ban precheck positive for %s", job.job_id)
    else:
        stages["ban_precheck"] = {"ok": True, "banned": False}
    _emit_progress()

    # --- PARALLEL BATCH 1: network/perimeter checks (all independent, no auth needed) ---
    # service_exposure + exposure_fanout + subtakeover + cors + graphql_unauth run concurrently.
    # (openapi_autodiscovery already ran in step 0c so its routes are in the surface.)
    import asyncio as _asyncio
    await _asyncio.gather(
        _run_stage("service_exposure", "infra-exposure", deps._stage_service_exposure(job, settings)),
        _run_stage("exposure_fanout", "exposure", deps._stage_exposure_fanout(job)),
        _run_stage("subtakeover", "takeover", deps._stage_subtakeover(job)),
        _run_stage("cors", "access-control", deps._stage_cors(job)),
        _run_stage("graphql_unauth", "exposure", deps._stage_graphql_unauth(job, endpoint_map)),
        _run_stage("s3_bucket_exposure", "cloud-misconfiguration", deps._stage_s3_bucket_exposure(job, endpoint_map)),
        _run_stage("firebase", "cloud-misconfiguration", deps._stage_firebase(job, endpoint_map)),
        _run_stage("security_headers", "misconfiguration", deps._stage_security_headers(job, endpoint_map)),
        _run_stage("wordpress_xmlrpc", "broken-auth", deps._stage_wordpress_xmlrpc(job, endpoint_map)),
        _run_stage("wordpress_userenum", "broken-auth", deps._stage_wordpress_userenum(job, endpoint_map)),
        _run_stage("cms_version_cve", "vulnerable-component", deps._stage_cms_version_cve(job, endpoint_map)),
        _run_stage("wp_batch_rce", "vulnerable-component", deps._stage_wp_batch_rce(job, endpoint_map)),
        _run_stage("servicenow_rce", "vulnerable-component", deps._stage_servicenow_rce(job, endpoint_map)),
        # Gap closures: cache deception (read-only GET) always runs; XXE only in active mode.
        _run_stage("cache_deception", "access-control", deps._stage_cache_deception(job, endpoint_map)),
        # Cache poisoning (3-header battery, read-only GETs) — same category as
        # cache_deception (both are shared-cache attacks).
        _run_stage("cache_poisoning", "access-control", deps._stage_cache_poisoning(job)),
        # HTTP request smuggling (timing-oracle CL.TE/TE.CL). Safe: probe hangs
        # a vulnerable parser but never smuggles a payload into another user's
        # request stream; the deep pass gate here so a target with a fronted
        # apex gets checked once per scan without an operator having to fire the
        # standalone ``http_smuggling_scan`` MCP tool.
        _run_stage("http_smuggling", "misconfiguration", deps._stage_http_smuggling(job)),
    )

    # Wrapper: _stage_sourcemap_exposure now returns (findings, stats, endpoints).
    # Merge extracted API paths into endpoint_map so later stages test them.
    async def _sourcemap_with_merge(_job, _emap):
        js_result = job_manager.get_js_recon(job.job_id)
        f, s, eps = await deps._stage_sourcemap_exposure(
            _job, _emap, js_result=js_result,
        )
        if eps:
            s["routes_merged"] = _merge_endpoints(eps)
            deps.logger.info(
                "deep_scan: sourcemap extracted %d API paths, merged %d new endpoints",
                len(eps), s.get("routes_merged", 0),
            )
        return f, s

    # --- PARALLEL BATCH 2: surface write/content probes + CSRF + open-redirect (independent) ---
    # credential_scan + authz_bypass + csrf + open_redirect + crlf run concurrently.
    # unauth_write SENDS DATA WRITES (sentinel PATCH/POST/PUT/DELETE) → active-gated, so a
    # read-only (active=False) pass never mutates the target (the cart-1000-on-prod class).
    batch2 = [
        _run_stage("credential_scan", "pii-exposure", deps._stage_credential_scan(job, endpoint_map)),
        _run_stage("authed_credential_scan", "pii-exposure",
                   deps._stage_authed_credential_scan(role_manager, job, endpoint_map, target_roles)),
        _run_stage("authz_bypass", "access-control", deps._stage_authz_bypass(job, endpoint_map)),
        _run_stage("csrf", "csrf", deps._stage_csrf(job)),
        _run_stage("open_redirect", "access-control", deps._stage_open_redirect(job, endpoint_map)),
        _run_stage("crlf_injection", "injection", deps._stage_crlf_injection(job, endpoint_map)),
        _run_stage("host_injection", "injection", deps._stage_host_injection(job, endpoint_map)),
        _run_stage("nginx_alias_traversal", "path-traversal", deps._stage_nginx_alias_traversal(job, endpoint_map)),
        _run_stage("sourcemap_exposure", "information-disclosure",
                   _sourcemap_with_merge(job, endpoint_map)),
        _run_stage("hpp", "injection", deps._stage_hpp(job, endpoint_map)),
        _run_stage("ssti", "injection", deps._stage_ssti(job, endpoint_map)),
        # Always-on: OTP/secret-code disclosure + aggressive BOLA param sweep
        _run_stage("otp_disclosure", "broken-auth",
                   deps._stage_otp_disclosure(job, endpoint_map, role_manager, target_roles)),
        _run_stage("param_bola_sweep", "access-control",
                   deps._stage_param_bola_sweep(job, endpoint_map, role_manager, target_roles)),
    ]
    # active stages always run (active=True by default now)
    batch2.insert(0, _run_stage("unauth_write", "access-control",
                                deps._stage_unauth_write(job, endpoint_map)))
    batch2.append(_run_stage("file_upload", "misconfiguration",
                             deps._stage_file_upload(job, endpoint_map)))
    # XXE: active (sends XML bodies); SSRF-post-body: active (sends JSON with URL fields).
    # NoSQL + proto-pollution: active (send injection payloads / mutate prototype state).
    if active:
        batch2.append(_run_stage("xxe_probe", "injection",
                                 deps._stage_xxe_probe(job, endpoint_map, oast_client=oast_client)))
        batch2.append(_run_stage("ssrf_post_body", "ssrf",
                                 deps._stage_ssrf_post_body(job, endpoint_map,
                                                       oast_client=oast_client,
                                                       role_manager=role_manager,
                                                       target_roles=target_roles)))
        batch2.append(_run_stage("nosql", "injection",
                                 deps._stage_nosql(job, endpoint_map)))
        batch2.append(_run_stage("proto_pollution", "injection",
                                 deps._stage_proto_pollution(job, endpoint_map)))
        batch2.append(_run_stage("orm_leak", "injection",
                                 deps._stage_orm_leak(job, endpoint_map)))
        batch2.append(_run_stage("llm_redteam", "injection",
                                 deps._stage_llm_redteam(job, endpoint_map, active)))
        batch2.append(_run_stage("captcha_gate_bypass", "access-control",
                                 deps._stage_captcha_gate_bypass(job, endpoint_map)))
    else:
        for _s in ("xxe_probe", "ssrf_post_body", "nosql", "proto_pollution", "orm_leak",
                   "llm_redteam", "captcha_gate_bypass"):
            stages[_s] = {"ok": True, "skipped": "active probe — pass active=true", "findings": 0}
    await _asyncio.gather(*batch2)

    # --- PARALLEL BATCH 2b: object-id authz probes (read-only, no auth needed) ---
    # idor sweep (Gap 2) + sub-resource discovery (Gap 5) + cross-host/WAF-bypass (Gap 8)
    # are read-only GET. webhook_audit POSTs to payment endpoints → active-gated.
    batch2b = [
        _run_stage("idor_sweep", "access-control", deps._stage_idor_sweep(job, endpoint_map)),
        _run_stage("query_id_sweep", "access-control",
                   deps._stage_query_id_sweep(role_manager, job, endpoint_map, target_roles)),
        _run_stage("admin_diff_sweep", "access-control",
                   deps._stage_admin_diff_sweep(role_manager, job, endpoint_map, target_roles)),
        _run_stage("subresource_probe", "access-control", deps._stage_subresource_probe(job, endpoint_map)),
        _run_stage("cross_host_idor", "access-control", deps._stage_cross_host_idor(job, endpoint_map)),
        # L4 BFLA — function-level authz. Read functions run always; state-changing functions
        # only under active (the agent gates writes on staging=active). Self-skips without a gradient.
        _run_stage("bfla", "access-control",
                   deps._stage_bfla(role_manager, job, endpoint_map, settings, active)),
    ]
    if active:
        batch2b.append(_run_stage("webhook_audit", "access-control",
                                  deps._stage_webhook_audit(job, endpoint_map, role_manager)))
        # secret_chain (credential-reuse seating) already ran early, in the provisioning
        # phase (stage "0a-quinquies"), so the seated role drives every authz stage below.
        # L5 canary-CREATE BOLA — owner-field-less cross-tenant read (creates objects → active).
        batch2b.append(_run_stage("canary_create_bola", "access-control",
                                  deps._stage_canary_create(role_manager, job, endpoint_map, settings)))
    else:
        stages["webhook_audit"] = {
            "ok": True, "skipped": "active POST probe — pass active=true", "findings": 0,
        }
        stages["canary_create_bola"] = {
            "ok": True, "skipped": "active create probe — pass active=true", "findings": 0,
        }
    await _asyncio.gather(*batch2b)

    # --- SHARK Ring-1: immediate write-escalation on read-BOLA (fast-p0 GATE 5) -----
    # batch2b just produced any read-BOLA findings the pass will ever see (idor_sweep,
    # query_id_sweep, admin_diff_sweep, subresource_probe, cross_host_idor, bfla). Fire
    # bola_write_escalation NOW instead of waiting until the end of the pass so the
    # write-BOLA finding lands while the read-BOLA is still hot capability, and so
    # downstream stages that read deep_findings (escalation, correlation) see the
    # write-class finding without depending on end-of-pass sequencing. The late-pass
    # call below stays as a catch-all for read-BOLA emitted by other stages later;
    # fingerprint dedup in bola_write_escalation makes the double-fire safe.
    if active and not _past_deadline():
        await _run_stage(
            "bola_write_escalation_ring1", "access-control",
            deps._stage_bola_write_escalation(job, list(deep_findings)),
        )
    else:
        stages["bola_write_escalation_ring1"] = {
            "ok": True, "skipped": "active write probe — pass active=true", "findings": 0,
        }

    # --- POOL FOREIGN-UUID SWEEP: OMEGA capability-chaining at data-flow level ------
    # Runs AFTER batch2b so the id-pool (populated automatically by every response via
    # the RoleManager hook) has real foreign UUIDs the target already handed out. Then
    # every user-id-shaped query param on any authed 200 endpoint is retried with those
    # foreign UUIDs — the mechanism that turns 1 dumped UUID list into N chained
    # cross-user probes without a per-target checklist (a reference target P0-15 pattern).
    await _run_stage("pool_foreign_id_sweep", "access-control",
                     deps._stage_pool_foreign_id_sweep(role_manager, job, endpoint_map, target_roles))

    # --- UUIDv1 NEIGHBOUR BOLA: timestamp-predictable object ids (S3) ---------------
    # Runs after the pool is populated so a v1 UUID observed anywhere on the caller's
    # own reads becomes a seed for the ±timestamp walk. Complements
    # pool_foreign_id_sweep — that needs a FOREIGN uuid in the pool; v1 predictor works
    # from ONE seed (own or foreign).
    await _run_stage("uuid_v1_bola", "access-control",
                     deps._stage_uuid_v1_bola(role_manager, job, endpoint_map, target_roles))

    # --- FIELD-SELECTION LEAK (S1) + AUTOCOMPLETE ENUM (S2): authed data leaks ------
    # Both are read-only cheap sweeps. Field selection surfaces password/token/secret
    # keys that the baseline response never showed; autocomplete surfaces mass PII from
    # single-letter queries. Neither needs a foreign id; both fire on any authed
    # surface with matching endpoint shapes.
    await _asyncio.gather(
        _run_stage("field_selection_leak", "pii-exposure",
                   deps._stage_field_selection_leak(role_manager, job, endpoint_map, target_roles)),
        _run_stage("autocomplete_enum", "pii-exposure",
                   deps._stage_autocomplete_enum(role_manager, job, endpoint_map, target_roles)),
    )

    # --- MFA BYPASS (S5): active-gated (posts null-code to verify endpoints) ---------
    if active and not _past_deadline():
        await _run_stage("mfa_bypass", "broken-auth",
                         deps._stage_mfa_bypass(role_manager, job, endpoint_map, target_roles,
                                           active=True))
    else:
        stages["mfa_bypass"] = {
            "ok": True, "skipped": "active MFA verify probe — pass active=true", "findings": 0,
        }

    # --- HEADER IDENTITY SPOOF: proxy-trust auth bypass (a reference target P0-01) ---------------
    # Runs after the pool is populated so it can impersonate REAL foreign ids the target
    # leaked. An endpoint that denies anon (401/403) but returns 200 once an X-User-Id /
    # X-Auth-User header names a victim = the back-end trusts a client-supplied identity
    # header with no JWT — a full auth bypass.
    await _run_stage("header_identity_spoof", "access-control",
                     deps._stage_header_identity_spoof(job, endpoint_map, role_manager, target_roles))

    # --- BOLA WRITE ESCALATION: auto-chain read BOLA → write/delete probe ---
    # Runs after idor_sweep/query_id_sweep complete so confirmed findings are available.
    # Active-gated: mutating HTTP methods (PATCH/PUT/DELETE) on the confirmed IDOR URLs.
    if active and not _past_deadline():
        await _run_stage(
            "bola_write_escalation", "access-control",
            deps._stage_bola_write_escalation(job, list(deep_findings)),
        )
    else:
        stages["bola_write_escalation"] = {
            "ok": True, "skipped": "active write probe — pass active=true", "findings": 0,
        }

    # --- ACTION-BOLA SWEEP: independent cross-tenant WRITE (no read-BOLA needed) ---
    # write_escalation above only chains a CONFIRMED read BOLA; this covers the 41.7%
    # action-level BOLA class that has no read twin (arxiv 2605.25865) — every id-taking
    # write endpoint is fired at a foreign object as the attacker, and CONFIRMED only when
    # a second identity observes the effect. Active-gated (issues real mutating requests).
    if active and not _past_deadline():
        await _run_stage(
            "action_bola_sweep", "access-control",
            deps._stage_action_bola_sweep(role_manager, job, endpoint_map, target_roles),
        )
    else:
        stages["action_bola_sweep"] = {
            "ok": True, "skipped": "active write probe — pass active=true", "findings": 0,
        }

    # --- ESCALATION ENGINE: confirmed BOLA-read → proven mass-PII dump ---
    # The post-confirm stage (docs/LEO_XBOW_BUILDPLAN §2): every confirmed single-object
    # BOLA is auto-driven across the resource's id-space to its worst outcome — a mass dump
    # — each extra victim proven by the same canary oracle, not a bare 2xx. READ-ONLY (GET),
    # so it runs regardless of `active`; budget-gated so it never overruns the deadline.
    if not _past_deadline():
        await _run_stage(
            "escalation", "access-control",
            deps._stage_escalation(role_manager, job, endpoint_map, list(deep_findings),
                              settings, _deadline),
        )
    else:
        stages["escalation"] = {
            "ok": True, "skipped": "deep_scan_budget exceeded", "findings": 0,
        }

    # L3 attacker-brain hunt loop — LLM hypothesize→probe→ΔmODEL→chain. Active-gated (it can
    # send write probes) and self-skips when no LLM client is configured. Runs after the authz
    # probes so its prompt can chain off findings already gathered this pass.
    if active and not _past_deadline():
        await _run_stage("attacker_brain", "hypothesis",
                         deps._stage_attacker_brain(job, endpoint_map, settings, list(deep_findings)))
    else:
        stages["attacker_brain"] = {
            "ok": True, "skipped": "LLM+active stage — pass active=true", "findings": 0,
        }

    async def _active_skip_coro(default: str) -> tuple[list, dict]:
        """Awaitable skip result for use inside asyncio.gather() active-skip branches."""
        return [], {
            "ok": True,
            "skipped": "deep_scan_budget exceeded" if _past_deadline() else default,
            "findings": 0,
        }

    # --- PARALLEL BATCH 3: auth-analysis stages (offline/read-only, all independent) ---
    # jwt_audit + oauth_audit run concurrently — both offline/metadata-only.
    # jwt_algo_confusion: active (sends forged tokens), run alongside other auth stages.
    await _asyncio.gather(
        _run_stage("jwt_audit", "access-control", deps._stage_jwt(role_manager, target_roles)),
        _run_stage("oauth_audit", "access-control", deps._stage_oauth(job)),
        _run_stage("websocket", "exposure", deps._stage_websocket(job, active=active)),
        _run_stage("graphql_bola", "access-control",
                   deps._stage_graphql_bola(role_manager, job, endpoint_map, target_roles, timeout)),
        _run_stage("jwt_algo_confusion", "broken-auth",
                   deps._stage_jwt_algo_confusion(job, endpoint_map, role_manager)
                   if active else _active_skip_coro("active probe — pass active=true")),
    )
    # Active write/probe stages below are also gated by the overall deadline (S3):
    # once the budget is spent they short-circuit so a scan can never run unbounded.
    def _active_skip(default: str) -> dict:
        return {
            "ok": True,
            "skipped": "deep_scan_budget exceeded" if _past_deadline() else default,
            "findings": 0,
        }

    # 8) Mass-assignment privilege escalation (ACTIVE write — only when explicitly enabled).
    if active and not _past_deadline():
        massassign_findings, massassign_stage = await deps._stage_massassign(
            role_manager, job, endpoint_map, target_roles
        )
        stages["massassign"] = massassign_stage
        _persist("massassign", "access-control", massassign_findings,
                 f"{len(massassign_findings)} massassign finding(s)")
        _emit_progress()

        # Self-escalating pipeline (Phase 0.2): a confirmed marker-flip escalation
        # (Evidence.hijacked_role set) means MassAssignScanner already promoted that
        # role's OWN privilege in role_manager — access_control ran with the OLD
        # (lower) privilege in step 1, above. Re-run it once now so vertical-access
        # findings reflect what the now-elevated identity can actually reach.
        # access_control_agent reads role_manager live, so no other wiring is needed.
        # Bounded to a single extra pass — never recurses.
        escalated_roles = {
            f.evidence.hijacked_role for f in massassign_findings
            if f.evidence and f.evidence.hijacked_role
        }
        if escalated_roles and getattr(settings, "self_escalating_pipeline", True):
            try:
                report = await access_control_agent.run(endpoint_map, timeout=timeout)
                job_manager.set_access_control_report(job.job_id, report)
                deep_findings.extend(report.findings)
                stages["access_control_escalated_recheck"] = {
                    "ok": True, "findings": len(report.findings),
                    "reason": f"role(s) promoted by massassign: {sorted(escalated_roles)}",
                }
            except Exception as exc:  # defensive: one detector must not abort the chain
                deps.logger.exception(
                    "deep_scan: escalated access_control recheck failed for %s", job.job_id
                )
                stages["access_control_escalated_recheck"] = {"ok": False, "error": str(exc)}
    else:
        stages["massassign"] = _active_skip("active write — pass active=true")
    # 8·reg) Open-registration privilege escalation (ACTIVE — creates throwaway accounts).
    #        Needs no session: it targets the PUBLIC signup, so it runs whether or not
    #        an authenticated identity exists (open-reg→admin is the top real crit here).
    if active and not _past_deadline():
        await _run_stage(
            "register_privesc", "access-control",
            deps._stage_register_privesc(job, endpoint_map),
        )
    else:
        stages["register_privesc"] = _active_skip("active write — pass active=true")
    # 8·preg) Dedicated privileged-role registration path (ACTIVE — creates a real account).
    if active and not _past_deadline():
        await _run_stage(
            "privileged_register_probe", "access-control",
            deps._stage_privileged_register_probe(job, endpoint_map),
        )
    else:
        stages["privileged_register_probe"] = _active_skip("active write — pass active=true")
    # 8·upt) Path traversal via upload filename (ACTIVE — writes a real probe file).
    if active and not _past_deadline():
        await _run_stage(
            "upload_path_traversal", "injection",
            deps._stage_upload_path_traversal(job, endpoint_map),
        )
    else:
        stages["upload_path_traversal"] = _active_skip("active write — pass active=true")
    # 8·upct) Upload Content-Type trust -> stored XSS (ACTIVE — writes a real probe file).
    if active and not _past_deadline():
        await _run_stage(
            "upload_content_type_trust", "injection",
            deps._stage_upload_content_type_trust(job, endpoint_map),
        )
    else:
        stages["upload_content_type_trust"] = _active_skip("active write — pass active=true")
    # 8·orm) ORM/schema error disclosure via invalid enum (ACTIVE — write probes).
    if active and not _past_deadline():
        await _run_stage(
            "orm_error_disclosure", "misconfiguration",
            deps._stage_orm_error_disclosure(job, endpoint_map),
        )
    else:
        stages["orm_error_disclosure"] = _active_skip("active write — pass active=true")
    # 8·cm) Credential-minting IDOR (ACTIVE — issues a real artifact for role_b).
    if active and not _past_deadline():
        await _run_stage(
            "credential_minting_idor", "access-control",
            deps._stage_credential_minting_idor(role_manager, job, endpoint_map,
                                           target_roles, role_own_ids),
        )
    else:
        stages["credential_minting_idor"] = _active_skip("active write — pass active=true")
    # 8·rl) Missing brute-force throttle on login/OTP/promo (ACTIVE — request burst).
    if active and not _past_deadline():
        await _run_stage("ratelimit", "broken-auth", deps._stage_ratelimit(job, endpoint_map))
    else:
        stages["ratelimit"] = _active_skip("active burst probe — pass active=true")
    # 8·ue) Username enumeration on login (ACTIVE — wrong-password probes, non-intrusive).
    if active and not _past_deadline():
        await _run_stage("userenum", "broken-auth", deps._stage_user_enum(job, endpoint_map))
    else:
        stages["userenum"] = _active_skip("active login probe — pass active=true")
    # 8a) Default credentials on Basic-auth admin/infra panels (ACTIVE — login attempts).
    #     Turns "panel reachable" into "inside the admin panel" (Critical).
    if active and not _past_deadline():
        await _run_stage("default_creds", "broken-auth", deps._stage_default_creds(job))
    else:
        stages["default_creds"] = _active_skip("active probe (login attempts) — pass active=true")
    # 8b) Unauth object-creation scale probe (ACTIVE — it creates an object; Gap 9).
    if active and not _past_deadline():
        await _run_stage(
            "create_scale", "access-control",
            deps._stage_create_scale(job, endpoint_map),
        )
    else:
        stages["create_scale"] = _active_skip("active write (creates objects) — pass active=true")
    # 9) Host-header reset poisoning → takeover (ACTIVE + needs an OAST collector).
    if active and not _past_deadline():
        await _run_stage(
            "reset_poison", "account-takeover",
            deps._stage_reset_poison(role_manager, job, endpoint_map, oast_client, None),
        )
    else:
        stages["reset_poison"] = _active_skip("active probe — pass active=true")
    # 9a-bis) Log4Shell/JNDI injection across commonly-logged headers (ACTIVE + needs an
    #         OAST collector — this class has no in-band oracle at all).
    if active and not _past_deadline():
        await _run_stage(
            "log4shell", "injection",
            deps._stage_log4shell(role_manager, job, endpoint_map, oast_client),
        )
    else:
        stages["log4shell"] = _active_skip("active probe — pass active=true")
    # 9b) Password reset with NO token verification (ACTIVE — changes a prov_* password).
    if active and not _past_deadline():
        await _run_stage(
            "reset_no_verify", "account-takeover",
            deps._stage_reset_no_verify(role_manager, job, endpoint_map, target_roles),
        )
    else:
        stages["reset_no_verify"] = _active_skip("active write — pass active=true")
    # 9c) State-changing action reachable via plain GET (ACTIVE — the GET may act).
    if active and not _past_deadline():
        await _run_stage(
            "state_changing_get", "csrf",
            deps._stage_state_changing_get(role_manager, job, endpoint_map, target_roles),
        )
    else:
        stages["state_changing_get"] = _active_skip("active probe — pass active=true")
    # 9d) Cross-role stored XSS: role A writes payload, role B's headless render
    #     executes it (ACTIVE write; OAST- and >=2-role-gated). Targets are
    #     auto-suggested from the JS surface — see _stage_stored_xss_crossrole.
    if active and not _past_deadline():
        await _run_stage(
            "stored_xss_crossrole", "injection",
            deps._stage_stored_xss_crossrole(
                role_manager, job, endpoint_map, target_roles, oast_client),
        )
    else:
        stages["stored_xss_crossrole"] = _active_skip("active write — pass active=true")
    # 9e) Deserialization (PHP/Java/Pickle/YAML) — surface detection + gadget probe (ACTIVE).
    if active and not _past_deadline():
        await _run_stage(
            "deserialization", "injection",
            deps._stage_deserialization(job, endpoint_map),
        )
    else:
        stages["deserialization"] = _active_skip("active probe (sends gadget payloads) — pass active=true")

    # 9b) Origin-behind-WAF discovery — the apex's own origin answering directly on a bare
    #     IP is the #1 real WAF bypass. Read-only; only fires when the apex IS WAF-fronted.
    if not _past_deadline():
        await _run_stage(
            "origin_exposure", "exposure",
            deps._stage_origin_exposure(job, apex_waf=waf_fp, settings=settings),
        )
    else:
        stages["origin_exposure"] = _active_skip("deep_scan budget exceeded")

    # 10) Host-fanout deep scan — the apex is the hardened WAF'd front; the unauth
    #     criticals live on the unfronted hosts (dev/staging mirrors, admin/api
    #     subdomains, bare IPs). Promote the top-N discovered hosts to first-class
    #     deep targets, each with its OWN WAF routing. Sequential + bounded.
    max_fanout_hosts = getattr(settings, "max_fanout_hosts", 0)
    if host_fanout and max_fanout_hosts and not _past_deadline():
        await _run_stage(
            "host_fanout", "exposure",
            deps._stage_host_fanout_deep(
                job, settings=settings, role_manager=role_manager,
                access_control_agent=access_control_agent,
                apex_waf=waf_fp, work_dir=work_dir, active=active,
                bola_agent=bola_agent, roles=target_roles,
            ),
        )
    else:
        stages["host_fanout"] = {
            "ok": True,
            "skipped": (
                "deep_scan_budget exceeded" if _past_deadline()
                else "host_fanout disabled" if not host_fanout
                else "max_fanout_hosts=0"
            ),
            "findings": 0,
        }

    # LAST: the loud active flood (nuclei/dalfox/sqlmap/SSTI/ffuf). Everything above —
    # authed re-crawl, cheap internal-client probes, all authz stages, host fan-out —
    # has now run on a clean IP; if the flood gets the scanner WAF-banned, nothing
    # reachability-sensitive is left to blind.
    await _surface_flood()


    return ExecutionResult(early_ban_warning=early_ban_warning, persist=_persist)
