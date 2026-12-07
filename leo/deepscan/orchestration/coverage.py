"""Coverage synthesis, cleanup and final deep-scan summary."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from ...wafdetect import WafFingerprint
from .contracts import PersistFindings
from .preparation import DeepScanContext


async def finalize_coverage(*, context: DeepScanContext, target_roles: list[str],
                            provision_summary: dict[str, Any] | None,
                            broken_roles: dict[str, str], oast_client: object | None,
                            early_ban_warning: str | None, waf_fp: WafFingerprint,
                            persist: PersistFindings,
                            dependencies: SimpleNamespace) -> dict[str, Any]:
    job = context.job
    job_manager = context.job_manager
    role_manager = context.role_manager
    settings = context.settings
    stages = context.stages
    deep_findings = context.deep_findings
    ban_sentinel = context.ban_sentinel
    deps = dependencies
    _persist = persist
    severity = deps._count_by_severity(deep_findings)
    # authenticated = True only when at least one role in target_roles has a
    # non-empty live session (cookies or token). bool(target_roles) would lie if
    # all remaining roles somehow lost their sessions between validation and now.
    authenticated = False
    for _r in target_roles:
        try:
            if not (await role_manager.get_session(_r)).as_scan_auth().is_empty():
                authenticated = True
                break
        except Exception:
            deps.logger.debug("session check for role %s failed", _r, exc_info=True)
    coverage: dict = {
        "authenticated": authenticated,
        "identities": target_roles,
        "provisioned": provision_summary,
        "authed_endpoints_added": stages.get("authed_recrawl", {}).get("endpoints", 0),
        "authz_classes_run": [
            name
            for name in (
                "service_exposure", "openapi_autodiscovery", "js_config_hosts",
                "graphql_unauth", "open_redirect", "crlf_injection", "host_injection",
                "nginx_alias_traversal", "sourcemap_exposure", "hpp", "s3_bucket_exposure",
                "security_headers", "wordpress_xmlrpc", "ssti", "cms_version_cve",
                "admin_panel_discovery",
                "access_control", "unauth_write", "credential_scan",
                "authed_credential_scan", "authz_bypass",
                "idor_sweep", "query_id_sweep", "subresource_probe", "webhook_audit",
                "secret_chain", "cross_host_idor", "bfla", "canary_create_bola",
                "bola", "ssrf_metadata", "csrf",
                "jwt_audit", "oauth_audit", "websocket", "graphql_bola", "massassign",
                "register_privesc", "privileged_register_probe", "upload_path_traversal",
                "upload_content_type_trust", "orm_error_disclosure",
                "access_control_escalated_recheck", "credential_minting_idor",
                "create_scale", "reset_poison", "reset_no_verify", "state_changing_get",
                "stored_xss_crossrole", "origin_exposure", "host_fanout",
                "cache_deception", "xxe_probe", "ssrf_post_body",
                "nosql", "proto_pollution", "jwt_algo_confusion", "log4shell",
            )
            if stages.get(name, {}).get("ok")
            and not stages.get(name, {}).get("skipped")
        ],
        "perimeter_only": not authenticated,
    }

    # Self-blindness check: don't let a scan whose internal probe was blocked or
    # timed out report "clean". If the built-in crawler reached 0 live endpoints
    # but external recon (katana) recovered some, the authz surface — and thus
    # the whole authz verdict — is unreliable and must be flagged loudly.
    health = deps.surface_health(job_manager, job.job_id, job)
    coverage["surface_health"] = health
    warnings: list[str] = []
    if early_ban_warning:  # P0.3: apex already banned on the pre-scan probe
        warnings.append(early_ban_warning)
    if health.get("blind_internal_probe"):
        warnings.append(
            "internal crawler reached 0 live endpoints while external recon "
            f"(katana) recovered {health['recon_endpoints']} — the built-in probe "
            "is likely blocked or timing out; authz coverage may undercount. "
            "Confirm reachability (try the app host directly) or import_session."
        )
    ban = deps._midscan_ban_warning(stages)  # E: scanner got WAF-IP-banned mid-scan
    if ban:
        warnings.append(ban)
    # E-live: BanSentinel's density verdict over EVERY response the scan made — catches a
    # throttle/ban that _midscan_ban_warning (post-hoc, needs 2 dead stages) would miss.
    _ban_verdict = ban_sentinel.verdict()
    coverage["ban_sentinel"] = {"verdict": _ban_verdict.value,
                                "should_reroute": ban_sentinel.should_reroute()}
    if _ban_verdict is not deps.BanState.OK and not ban:
        warnings.append(
            f"live ban-density sentinel = {_ban_verdict.value.upper()} over the scan's "
            "responses — the egress IP is being throttled/blocked, so coverage undercounts. "
            + ("Reroute through the VPS proxy (127.0.0.1) or a fresh egress IP and re-run."
               if ban_sentinel.should_reroute()
               else "Slow the request rate or reroute through the VPS proxy and re-run.")
        )
    if broken_roles:  # F: roles dropped for unresolvable host or failed login
        warnings.append(
            "role(s) skipped — login failed or host unreachable: "
            + "; ".join(f"{r} ({why})" for r, why in broken_roles.items())
        )
    # G: infra/datastore exposure self-report — was the datastore actually reached, or
    # did we only see the WAF edge? (the usual reason Redis/Mongo-behind-CDN is missed.)
    svc_stats = stages.get("service_exposure", {})
    if svc_stats.get("ok"):
        infra_summary, infra_warn = deps._infra_exposure_coverage(
            svc_stats, bool(getattr(waf_fp, "present", False)))
        coverage["infra_exposure"] = infra_summary
        if infra_warn:
            warnings.append(infra_warn)
    # S1: OAST blindness — the takeover detectors that confirm only via an out-of-band
    # callback (stored-XSS-cross-role, reset-poisoning) skip silently without a collector,
    # and blind SSRF/XXE/RCE lose their only oracle. Surface it loudly and never claim
    # full coverage when those crits could not be tested.
    _oast_blind = deps.oast_blind_classes(stages)
    coverage["oast"] = {
        "available": oast_client is not None,
        "blind_classes_untested": _oast_blind,
    }
    if _oast_blind:
        warnings.append(
            "no OAST collector configured — out-of-band takeover checks "
            f"({', '.join(_oast_blind)}) SKIPPED and blind SSRF/XXE/RCE cannot be "
            "confirmed. Set VULNSCAN_OAST_ENABLED=true + VULNSCAN_OAST_SERVER_URL to a "
            "self-hosted interactsh and re-run the active scan to test those crits."
        )
    # A1 — detector-health: a stage that raised (crashed) or blew its wall-clock ceiling
    # tested NOTHING for its class; that is a coverage HOLE, not a clean negative. This is
    # the exact failure that hid for a week (param_bola_sweep / bola_write_escalation
    # crashed on every hit, swallowed by _run_stage's except). Surface it three ways so it
    # can never again pass for "clean": a coverage field, a loud warning, and an INFO
    # finding in the stream the operator always reads (get_new_findings / report coverage).
    detector_failures = [
        {"stage": name, "error": (str(s.get("error")) or "")[:300]}
        for name, s in stages.items()
        if isinstance(s, dict) and s.get("ok") is False
    ]
    if detector_failures:
        coverage["detector_failures"] = detector_failures
        _crashed = ", ".join(d["stage"] for d in detector_failures)
        warnings.append(
            f"{len(detector_failures)} detector(s) CRASHED and tested nothing this run "
            f"({_crashed}) — treat these classes as UNTESTED (a crash is not a clean "
            "negative); re-run after the fix or probe them manually."
        )
        _persist("detector_health", "coverage", [deps.Finding(
            scanner="detector_health",
            category="coverage",
            target=job.target,
            host=deps.urlparse(job.target).hostname or "",
            endpoint=job.target,
            name=f"{len(detector_failures)} detector(s) crashed — classes went UNTESTED",
            description=(
                "These deep-scan stages raised an error and tested nothing this run: "
                + "; ".join(f"{d['stage']} ({d['error']})" for d in detector_failures)
                + ". A crash is NOT a clean negative — the corresponding vulnerability "
                "classes are UNTESTED, not safe. This finding exists so a silently dying "
                "detector can never again pass for 'clean'. Fix the detector or cover the "
                "class manually (probe_as / replay_all_roles / curl) before signing off."
            ),
            severity=deps.Severity.INFO,
            cvss=0.0,
            tags=["coverage-gap", "detector-failure", "untested"],
            remediation=(
                "Fix the crashing detector(s); until then treat the listed classes as "
                "blind spots and cover them manually before concluding they are clean."
            ),
            raw={"detector_failures": detector_failures},
            oracle_type=deps.OracleType.CONTENT,
            finding_status=deps.FindingStatus.POTENTIAL,
        )], f"{len(detector_failures)} detector(s) crashed")

    if warnings:
        coverage["warnings"] = warnings

    if not authenticated:
        coverage["reason"] = (
            (provision_summary or {}).get("skipped_reason")
            or (provision_summary or {}).get("error")
            or "no sessions configured and public self-signup was unavailable"
        )
        coverage["how_to"] = (
            "import a real session with import_session(role=..., cookie=...) then "
            "re-run deep_scan to test BOLA / IDOR / BFLA behind login"
        )

    # Synthesize a single machine-readable verdict so the caller (agent or report)
    # can instantly explain "why did this scan find little?" without parsing the dict.
    # Priority: most-impactful recall-killer first.
    _ban_hit = bool(ban) or bool(early_ban_warning)  # mid-scan OR pre-scan ban
    _blind = bool(health.get("blind_internal_probe"))
    _recrawl = stages.get("authed_recrawl", {})
    _authed_eps = _recrawl.get("endpoints", 0)
    _recrawl_ran = _recrawl.get("ok") and not _recrawl.get("skipped")
    _shallow_surface = authenticated and _recrawl_ran and _authed_eps == 0
    if _ban_hit:
        coverage["verdict"] = "WAF_BANNED"
    elif not authenticated:
        coverage["verdict"] = "NO_SESSION"
    elif _blind:
        coverage["verdict"] = "PROBE_BLIND"
    elif _shallow_surface:
        coverage["verdict"] = "SHALLOW_SURFACE"
    elif _oast_blind:
        # Everything else covered, but the out-of-band takeover crits could not be
        # tested — honest "blind spot remains", not a false FULL_COVERAGE.
        coverage["verdict"] = "OAST_BLIND"
    elif detector_failures:
        # A detector crashed mid-run — its class is a blind spot; never FULL_COVERAGE.
        coverage["verdict"] = "DETECTOR_CRASH"
    else:
        coverage["verdict"] = "FULL_COVERAGE"

    # Silent-trichotomy: split each class's silence into ran-clean / ran-blind / never-ran so a
    # WAF-blocked or crashed class can never pass for a trustworthy negative (the top silent
    # crit-loss). Pure classifier over the probe log + stage table; attached here so it is
    # persisted in the deep summary and reused by get_scan_status + the report. Diagnostic only —
    # never fail the scan over it. NOTE: probe_log_summary takes the ROOT work_dir (it appends
    # job_id via job_dir), not the per-job `work_dir` local (= settings.work_dir / job_id).
    try:
        from ...job_store import (
            classify_coverage as _classify_coverage,
            probe_log_summary as _probe_log_summary,
        )
        coverage["class_coverage"] = _classify_coverage(
            _probe_log_summary(settings.work_dir, job.job_id),
            stages, coverage["verdict"], coverage.get("authz_classes_run"),
        )
    except Exception:
        deps.logger.debug("class_coverage computation failed", exc_info=True)

    # Build context-aware next-step suggestions for the agent.
    # IMPORTANT: generate_report is NOT included — only call it when the user asks.
    next_steps: list[str] = []
    total_findings = len(deep_findings)
    if not authenticated:
        next_steps.append(
            "import_session(role='user', cookie='...') — "
            "provide a real browser session to test BOLA/IDOR/BFLA behind login, "
            "then call deep_scan(job_id) again for the authenticated pass"
        )
    if _oast_blind:
        next_steps.append(
            "configure a self-hosted OAST collector (VULNSCAN_OAST_ENABLED=true, "
            "VULNSCAN_OAST_SERVER_URL=https://<your-interactsh>) then re-run the active "
            f"scan — {', '.join(_oast_blind)} and blind SSRF/XXE/RCE need an out-of-band "
            "oracle to confirm and were skipped"
        )
    if total_findings:
        next_steps.append(
            f"correlate_findings(job_id) — deduplicate and group the "
            f"{total_findings} raw findings into unique issues"
        )
        next_steps.append(
            "verify_findings(job_id) — actively re-probe findings to confirm "
            "they are real (drops false positives)"
        )
    next_steps.append(
        "STOP and present the findings summary to the user — ask what they want "
        "to do next (drill into a finding, import session, run a focused probe, "
        "or get a report). Do NOT call generate_report automatically."
    )

    # Uninstall the response hook — the pool + oracle hits stay on ``job`` for
    # downstream consumers (report, verifier), but a lingering closure over ``job``
    # would leak into subsequent scans that reuse this ``RoleManager`` instance.
    role_manager.set_response_hook(None)
    from ..id_pool import pool_snapshot as _pool_snapshot
    _pool_summary = _pool_snapshot(job)

    # Convert accumulated universal-oracle hits into Findings and append to the deep
    # results — a magnitude / scale / signature / CORS hit on ANY response the scan
    # observed lands in the report even without a dedicated detector. Bounded per-oracle
    # dedup inside the hook keeps the finding count sane on chatty targets.
    _oracle_findings = deps.hits_to_findings(job)
    if _oracle_findings:
        deep_findings.extend(_oracle_findings)
        stages["universal_body_oracles"] = {
            "ok": True, "findings": len(_oracle_findings),
            "hits_by_kind": deps._summarize_oracle_hits(job._oracle_hits or []),
        }
    else:
        stages["universal_body_oracles"] = {
            "ok": True, "findings": 0,
            "note": "no universal-oracle hits on observed responses",
        }

    return {
        "ok": True,
        "ran": True,
        "roles": target_roles,
        "total_findings": total_findings,
        "by_severity": severity,
        "critical": severity.get("critical", 0),
        "high": severity.get("high", 0),
        "coverage": coverage,
        "perimeter_only": not authenticated,
        "stages": stages,
        "id_pool": _pool_summary,
        "next_steps": next_steps,
    }
