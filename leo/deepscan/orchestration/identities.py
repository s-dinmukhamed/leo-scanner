"""Identity selection, validation and authenticated surface preparation."""

from __future__ import annotations

from typing import Any

from .contracts import IdentityBindings, IdentityResult
from .preparation import DeepScanContext


async def resolve_identities(*, context: DeepScanContext, roles: list[str] | None,
                             active: bool, auto_provision: bool,
                             provisioner: object | None,
                             dependencies: IdentityBindings) -> IdentityResult:
    job = context.job
    job_manager = context.job_manager
    role_manager = context.role_manager
    settings = context.settings
    endpoint_map = context.endpoint_map
    timeout = context.timeout
    work_dir = context.work_dir
    stages = context.stages
    deep_findings = context.deep_findings
    logger = dependencies.logger
    _validate_role_dns = dependencies.validate_role_dns
    _validate_role_login = dependencies.validate_role_login
    _auto_provision = dependencies.auto_provision
    _stage_secret_chain = dependencies.stage_secret_chain
    _authed_recrawl = dependencies.authed_recrawl
    _behind_login_untested_finding = dependencies.behind_login_untested_finding
    _behind_login_no_session_finding = dependencies.behind_login_no_session_finding
    _replace_results = dependencies.replace_results
    ScannerResult = dependencies.scanner_result
    ScannerStatus = dependencies.scanner_status
    combined_endpoint_map = dependencies.combined_endpoint_map

    # 0a) Build and VALIDATE the role set BEFORE deciding whether to auto-provision.
    #     `roles` (explicit) else every configured role; keep only roles that (a)
    #     resolve and (b) actually log in to a non-empty session. Validating FIRST is
    #     the fix for the "nothing behind the login" failure mode: a single env-empty
    #     or dead role in roles.yaml left list_roles() non-empty and silently
    #     suppressed auto-provision, so target_roles ended empty and every authz stage
    #     ran anonymous. The provision gate below now keys on "no LIVE role survived",
    #     not "no role configured".
    target_roles = [r for r in (roles or role_manager.list_roles()) if role_manager.has_role(r)]

    # 0a-ter) DNS: drop roles whose login/CSRF host doesn't resolve. A config typo
    #     otherwise crashes the stage mid-run with a DNS error that reads just like a
    #     WAF block ("nodename nor servname"). Cookie/session roles carry no URLs and
    #     pass through.
    broken_roles: dict[str, str] = {}
    if target_roles:
        target_roles, broken_roles = await _validate_role_dns(role_manager, target_roles)

    # 0a-ter-bis) Login: drop roles where get_session raises (wrong credentials,
    #     connection refused, service down) OR returns an empty session (env-empty
    #     token, demo localhost roles that pass DNS but never log in).
    if target_roles:
        target_roles, login_failed = await _validate_role_login(
            role_manager, target_roles, target=job.target)
        broken_roles.update(login_failed)

    # 0a-quater) Auth-first: mint throwaway identities via the target's PUBLIC signup so
    #     the cross-account authz family actually runs with zero operator-issued creds.
    #     Fires when <=1 live role survived validation:
    #       * 0 roles  → mint two (prov_a/prov_b) — the original "nothing behind login" fix.
    #       * 1 role   → mint a SECOND distinct identity and APPEND it. Horizontal
    #         BOLA / canary-create / write-BOLA need >=2 distinct principals
    #         (idor_bola requires len>=2); a single imported/surviving session otherwise
    #         leaves that whole family dark. The authed re-crawl dedups by privilege
    #         level, so a same-priv 2nd identity adds no crawl cost. No-op when public
    #         signup is walled (the provisioner returns no account).
    #     Keyed on live-role COUNT, not "role configured" — a configured-but-dead role
    #     no longer blocks provisioning. Freshly-minted identities are login-validated
    #     the same way before they enter target_roles.
    provision_summary: dict[str, Any] | None = None
    minted_roles: set[str] = set()  # roles freshly provisioned THIS run (exempt from the stale-session signal)
    if auto_provision and len(target_roles) <= 1:
        existing_roles = list(target_roles)  # [] when none; [role] when topping up to two
        pre_roles = set(role_manager.list_roles())
        # Wire the mail sink so an email-verification signup gate can be completed
        # autonomously (degrades to None when disabled — no effect on other targets).
        mailsink = None
        mailsink_mail_domain = ""
        try:
            from ...mailsink import build_mailsink_client, mailpit_reachable
            ms_cfg = settings.mailsink_config()
            mailsink = build_mailsink_client(ms_cfg)
            # The sink is ON by default; only keep it if it actually answers from THIS
            # host. Off-VPS (or a firewalled/blocked sink) → drop to None so the
            # provisioner takes a clean email-verify skip instead of polling for mail
            # that can never arrive.
            # mail.tm is a remote public API — skip the local-reachability probe.
            if mailsink is not None and ms_cfg.provider != "mailtm" and not await mailpit_reachable(ms_cfg):
                logger.warning(
                    "⚠ MAILSINK UNREACHABLE at %s — email-verify targets will have "
                    "BOLA/BFLA class UNTESTED (this kills ~50%% of potential CRITs). "
                    "Fix: ensure mailpit is running on VPS and port 8025 is accessible.",
                    ms_cfg.base_url,
                )
                mailsink = None
            if mailsink is not None:
                if ms_cfg.provider == "mailtm":
                    # mail.tm: query available domain — accounts created per-email in provisioner.
                    _domain = await mailsink.get_mail_domain()
                    if _domain:
                        mailsink_mail_domain = _domain
                        logger.info("mail.tm active — using domain: %s", _domain)
                    else:
                        logger.warning("mail.tm domain query failed — mailsink disabled")
                        mailsink = None
                else:
                    mailsink_mail_domain = ms_cfg.mail_domain
        except Exception as exc:  # config/import must never abort provisioning
            logger.debug("mailsink wiring skipped: %s", exc)
        provision_summary = await _auto_provision(
            provisioner, role_manager, job, deep_findings, endpoint_map=endpoint_map,
            mailsink=mailsink, mailsink_mail_domain=mailsink_mail_domain,
        )
        new_roles = [r for r in role_manager.list_roles() if r not in pre_roles]
        if new_roles:
            new_roles, prov_failed = await _validate_role_login(
                role_manager, new_roles, target=job.target)
            # Keep the surviving operator/imported role AND the freshly minted one(s), so
            # the cross-user stages see >=2 principals.
            target_roles = existing_roles + new_roles
            minted_roles = set(new_roles)
            broken_roles.update(prov_failed)

    if broken_roles:
        stages["role_validation"] = {
            "ok": True, "broken_roles": broken_roles,
            "session_verification": {
                r: role_manager.verification_of(r)
                for r in broken_roles if hasattr(role_manager, "verification_of")
            },
        }

    # 0a-quinquies) CREDENTIAL-REUSE SEATING (runs BEFORE the authed re-crawl and every
    #     authz stage — this ordering is the whole point). Forge/exchange a JS-leaked JWT
    #     signing key or OAuth client_secret into a live session and seat it as a role, so
    #     when public signup is walled (OTP/MFA/invite-only) a leaked credential still
    #     becomes a behind-login identity. Placed here (not in a late batch) so the seated
    #     role (a) gets its own authed re-crawl → the richer authenticated surface, and
    #     (b) drives the primary BOLA/IDOR/access-control/BFLA/mass-assign stages as that
    #     identity instead of them running anonymously and the seat arriving too late.
    #     Active-gated (forges tokens to the target). Never fatal to the pass.
    if active:
        try:
            _sc_findings, _sc_meta = await _stage_secret_chain(
                job, endpoint_map, role_manager, target_roles
            )
            deep_findings.extend(_sc_findings)
            stages["secret_chain"] = _sc_meta
        except Exception:  # defensive: seating must never break the pass
            logger.exception("deep_scan: credential-reuse seating failed for %s", job.job_id)
            stages["secret_chain"] = {"ok": False, "error": "seating pass failed", "findings": 0}
    else:
        stages["secret_chain"] = {
            "ok": True, "skipped": "active forge probe — pass active=true", "findings": 0,
        }

    # 0a-bis) Authed re-crawl: ``endpoint_map`` above is the ANONYMOUS surface. Now that
    #     we hold session(s) (imported or just provisioned), re-crawl under them so the
    #     authenticated XHR/fetch routes (/api/me, /api/orders/{id}, ...) enter the
    #     surface BEFORE any stage runs — otherwise every authz detector below tests
    #     only what an anonymous visitor can reach (the "nothing behind the login" bug).
    #     Run each principal sequentially in isolation. Equal privilege values do not
    #     establish equal tenant, capabilities, or account state, and must not collapse
    #     traffic attribution.
    if target_roles and getattr(settings, "authed_recrawl", True):
        per_role: list[dict] = []
        for r in target_roles:
            per_role.append(
                await _authed_recrawl(role_manager, job, r, work_dir, timeout, settings)
            )
        total_added = sum(rc.get("endpoints", 0) or 0 for rc in per_role)
        stages["authed_recrawl"] = {
            "ok": all(rc.get("ok", True) for rc in per_role) if per_role else True,
            "roles": [rc.get("role") for rc in per_role if rc.get("role")],
            "endpoints": total_added,
            "authenticated_delta": sum(rc.get("authenticated_delta", 0) or 0 for rc in per_role),
            "budget_exhausted": any(rc.get("budget_exhausted", False) for rc in per_role),
            "session_verification": {
                r: role_manager.verification_of(r)
                for r in target_roles if hasattr(role_manager, "verification_of")
            },
            "per_role": per_role,
        }
        if total_added:
            rebuilt = combined_endpoint_map(job_manager, job.job_id, job)
            if rebuilt is not None:
                endpoint_map = rebuilt
    else:
        stages["authed_recrawl"] = {
            "ok": True,
            "skipped": "no authenticated identity" if not target_roles else "disabled",
            "endpoints": 0,
        }

    # 0b-bis) STALE/CROSS-TARGET SESSION signal: a role passed login-validation but the
    #     authed re-crawl exposed no authenticated surface → the session doesn't actually
    #     authenticate THIS target, so every authz stage below ran effectively anonymous
    #     while `roles: [...]` made it read as covered. Emit it loudly so behind-login is
    #     reported UNTESTED instead of silently clean. Pure coverage signal — no behavioral
    #     change to which identity runs (that reprovision path is VPS-gated follow-up work).
    _bl_untested = _behind_login_untested_finding(
        job.target, target_roles, stages.get("authed_recrawl", {}), minted_roles
    )
    # TOTAL-WALL sibling: ZERO roles survived (no import + signup walled). Mutually
    # exclusive with the stale-session finding above (that one needs a non-empty role
    # list). Without this, a fully-walled target's "behind-login untested" fact lives
    # only in coverage['reason'] (a stats dict) and the run can read as clean.
    _bl_no_session = _behind_login_no_session_finding(
        job.target, target_roles, provision_summary
    )
    _bl_finding = _bl_untested or _bl_no_session
    if _bl_finding is not None:
        # Inline persist (mirrors _persist_early, which is defined later in this scope).
        _replace_results(
            job, "coverage",
            ScannerResult(
                scanner="coverage", category="access-control", status=ScannerStatus.DONE,
                findings=[_bl_finding],
                summary="behind-login coverage unverified" + (
                    " (no session — auth walled)" if _bl_no_session is not None
                    else " (stale/cross-target session)"),
            ),
        )
        deep_findings.append(_bl_finding)
        stages["behind_login_coverage"] = {
            "ok": True, "untested": True, "roles": list(target_roles),
            "no_session": _bl_no_session is not None,
        }
        # SESSION-LIVENESS GATE (fast-p0 GATE 2): a dead session must not silently
        # drive every downstream authed stage as anonymous — those stages then
        # emit "findings=0" and the run reads as behind-login CLEAN. Empty the
        # target_roles list so authed stages hit their existing "no roles" skip
        # branch and record UNTESTED, not clean. The signal finding above is the
        # loud version; this is the enforcement half. Only fires when the
        # coverage signal did (either stale-session with zero authed endpoints,
        # or zero surviving roles) — never on a live session.
        if target_roles:
            logger.warning(
                "session-liveness gate: dead session detected — dropping %d role(s) "
                "from target_roles so downstream authed stages record UNTESTED, not clean",
                len(target_roles),
            )
        target_roles = []

    return IdentityResult(
        target_roles=target_roles, broken_roles=broken_roles,
        provision_summary=provision_summary, minted_roles=minted_roles,
        endpoint_map=endpoint_map,
    )
