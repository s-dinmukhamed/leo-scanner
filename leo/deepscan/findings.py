"""Deep-scan Finding builders — pure ``Finding`` constructors.

Carved out of ``orchestrator.py`` (C3). Each function turns already-proven probe
facts into a ``Finding`` (severity, evidence, MITRE/CWE where relevant). They depend
only on ``leo.models``, ``leo.wafdetect`` and ``.constants`` — no package helpers,
no network — which is why they extract cleanly ahead of ``helpers.py``. Pulled into
``orchestrator``/stages via ``from .findings import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import hashlib
from typing import Optional
from urllib.parse import urlparse

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from ..wafdetect import WafFingerprint
from .constants import *  # noqa: F401,F403  — builders reference caps constants by bare name

__all__ = [
    '_behind_login_untested_finding',
    '_behind_login_no_session_finding',
    '_captcha_bypass_finding',
    '_email_verify_bypass_finding',
    '_unfronted_mirror_finding',
    '_origin_exposed_finding',
    '_idor_finding',
    '_query_idor_finding',
    '_action_bola_finding',
    '_admin_sweep_finding',
    '_credential_minting_finding',
    '_subresource_finding',
    '_webhook_finding',
    '_webhook_finding_confirmed',
    '_webhook_finding_credited',
    '_cross_host_finding',
    '_create_scale_finding',
    '_bucket_secret_finding',
    '_unauth_write_finding',
    '_file_upload_finding',
    '_sentry_dsn_finding',
    '_bulk_credential_dump_finding',
    '_bulk_pii_dump_finding',
    '_plaintext_password_finding',
    '_seated_session_finding',
    '_secret_chain_finding',
    '_authz_bypass_finding',
    '_vite_source_finding',
    '_ssrf_post_body_finding',
    '_register_privesc_finding',
    '_privileged_register_finding',
    '_upload_traversal_finding',
    '_upload_content_type_finding',
    '_orm_error_finding',
    '_state_changing_get_finding',
    '_reset_no_verify_finding',
]


def _behind_login_untested_finding(
    job_target: str,
    target_roles: list[str],
    authed_recrawl_stage: dict,
    minted_roles: set[str],
) -> Optional["Finding"]:
    """Loud, honest coverage signal for the stale/cross-target-session trap.

    A role that passes login-validation (non-empty session) but exposes ZERO
    authenticated-only endpoints on the target is almost always a session that
    doesn't actually authenticate THIS target — a cookie imported for another
    engagement, or a token that parsed non-empty but the server rejects. The
    pipeline still lists it (``roles: [user_a]``), so every authz stage runs
    effectively anonymous while the surface *looks* covered — the silent
    "nothing behind the login, but it reads as clean" failure this fires against.

    Pure oracle (unit-testable). Fires only when: (a) we held role(s), (b) the
    authed re-crawl recovered 0 authenticated-only endpoints, and (c) NONE of the
    surviving roles were freshly provisioned this run — a just-minted prov_a on a
    thin app may legitimately expose little, whereas a pre-existing configured role
    that yields nothing is the stale-session smell. Returns None (no false alarm)
    when the re-crawl was skipped/disabled or it DID recover authed surface.
    """
    if not target_roles:
        return None
    stage = authed_recrawl_stage or {}
    if stage.get("skipped"):
        return None
    has_verification_evidence = "session_verification" in stage
    verification = stage.get("session_verification") or {}
    unverified_roles = ([r for r in target_roles
                         if (verification.get(r) or {}).get("status", "unknown") != "verified"]
                        if has_verification_evidence else [])
    zero_surface = int(stage.get("endpoints", 0) or 0) == 0
    recrawls = stage.get("per_role") or []
    failed_crawls = [row.get("role", "unknown") for row in recrawls
                     if row.get("crawl_success") is False or row.get("crawl_status") == "failed"]
    budget_roles = [row.get("role", "unknown") for row in recrawls
                    if row.get("budget_exhausted")]
    incomplete_crawl = bool(failed_crawls or budget_roles or stage.get("budget_exhausted"))
    if not zero_surface and not unverified_roles and not incomplete_crawl:
        return None
    if zero_surface and not unverified_roles and not incomplete_crawl and any(r in (minted_roles or set())
                                                    for r in target_roles):
        return None
    host = urlparse(job_target).hostname or ""
    roles_txt = ", ".join(target_roles)
    return Finding(
        scanner="coverage", category="access-control", target=job_target,
        host=host, endpoint=job_target,
        name="Behind-login coverage UNTESTED — identity or authenticated surface is unverified",
        description=(
            f"Role(s) {roles_txt} did not have both a verified identity signal and an "
            f"authenticated surface on {host}. A root HTTP response or non-empty session "
            f"does not prove identity. The affected BOLA/IDOR/BFLA/access-control surface "
            f"must remain UNTESTED, not clean."
        ),
        severity=Severity.MEDIUM,
        tags=["coverage-gap", "methodology", "authz-untested", "behind-login"],
        remediation=(
            "Import a fresh session for THIS target (import_session), or confirm auto-provision "
            "can register a new account here, then re-run the authenticated pass."
        ),
        raw={"template-id": "coverage-behind-login-untested",
             "roles": list(target_roles), "unverified_roles": unverified_roles,
             "authed_endpoints_added": int(stage.get("endpoints", 0) or 0),
             "session_verification": verification,
             "failed_crawls": failed_crawls, "budget_exhausted_roles": budget_roles},
        oracle_type=OracleType.CONTRACT,
    )
def _behind_login_no_session_finding(
    job_target: str,
    target_roles: list[str],
    provision_summary: Optional[dict],
) -> Optional["Finding"]:
    """Loud coverage signal for the TOTAL-WALL case: no session at all behind login.

    The sibling ``_behind_login_untested_finding`` fires when a role EXISTS but exposed
    no authed surface (stale session). This fires the strictly-worse case: ZERO roles
    survived — an imported session was never supplied and public self-signup was walled
    (CAPTCHA / email-verify / phone-OTP / invite / paid) or otherwise failed. Today that
    case lives only in ``coverage['reason']`` (a stats dict), so a fully-walled target can
    read as "clean" in the finding stream. This puts the untested fact into
    ``deep_findings``/ledger/report where the operator always looks.

    Pure oracle (unit-testable). Fires ONLY when ``target_roles`` is empty — mutually
    exclusive with the stale-session sibling (which requires a non-empty role list). The
    provisioner's ``skipped_reason`` (why signup walled) is surfaced verbatim so the
    operator gets an actionable next step, not a vague miss.
    """
    if target_roles:
        return None
    ps = provision_summary or {}
    reason = ps.get("skipped_reason") or ps.get("error") or (
        "no session was configured and public self-signup was unavailable"
    )
    host = urlparse(job_target).hostname or ""
    return Finding(
        scanner="coverage", category="access-control", target=job_target,
        host=host, endpoint=job_target,
        name="Behind-login UNTESTED — no session (auth walled, perimeter-only run)",
        description=(
            f"No authenticated identity was available for {host}: no session was imported "
            f"and auto-provision did not yield a live account ({reason}). The entire "
            f"behind-login surface — where the strongest, most-abundant P0s live "
            f"(mass-BOLA/IDOR, BFLA, authed admin) — was therefore NOT tested. This scan "
            f"covers the PERIMETER ONLY; it is NOT evidence the target is clean. Treat "
            f"behind-login as UNTESTED."
        ),
        severity=Severity.MEDIUM,
        tags=["coverage-gap", "methodology", "authz-untested", "behind-login", "no-session"],
        remediation=(
            "Supply a session for THIS target: import_session(role='user', cookie='<paste "
            "session cookie>') and re-run deep_scan; or, if public signup is open but was "
            "walled by CAPTCHA/OTP, provide one throwaway account so the cross-account "
            "BOLA/IDOR/BFLA family can run."
        ),
        raw={"template-id": "coverage-behind-login-no-session",
             "roles": [], "provision_skipped_reason": reason},
        oracle_type=OracleType.CONTRACT,
    )
def _captcha_bypass_finding(target: str, bypass: dict) -> Finding:
    """CRITICAL: a CAPTCHA-gated signup was bypassed via the direct API.

    The provisioner created a live account (register 2xx + working login — the
    proof-by-write) without solving the widget the human flow embeds. The widget is a
    UI-only gate: an attacker scripts unlimited account creation and reaches every
    authenticated surface behind it.
    """
    provider = bypass.get("provider", "captcha")
    signup_url = bypass.get("signup_url", target)
    source = bypass.get("widget_source", "signup-page")
    host = urlparse(signup_url).hostname or urlparse(target).hostname or ""
    return Finding(
        scanner="captcha_gate_bypass",
        category="access-control",
        target=signup_url,
        host=host,
        endpoint=signup_url,
        name=f"CAPTCHA UI-gate bypass on signup ({provider})",
        description=(
            f"The signup flow embeds a {provider} CAPTCHA widget ({source}), but "
            f"POSTing the registration API at {signup_url} directly created a live, "
            "loginable account with no CAPTCHA token. The widget only guards the UI "
            "form — the API never validates it. An attacker scripts unlimited account "
            "creation (spam, fraud, resource abuse) and, more importantly, reaches the "
            "authenticated surface — the BOLA/IDOR/BFLA classes that live behind login."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["captcha-bypass", "broken-authentication", "a07", "access-control",
              "unrestricted-registration"],
        remediation=(
            "Validate the CAPTCHA token server-side on the registration endpoint itself "
            "(verify with the provider's siteverify API), not only in the browser. Reject "
            "any registration request whose token is missing, empty, reused, or fails "
            "verification. Enforce the same check on every state-changing auth endpoint "
            "the widget fronts (login, password reset)."
        ),
        raw={"provider": provider, "signup_url": signup_url, "widget_source": source},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[
            f"captcha_provider={provider}",
            f"widget_source={source}",
            "account-created-without-token",
        ]),
    )
def _email_verify_bypass_finding(target: str, bypass: dict) -> Finding:
    """CRITICAL: an email-verification signup gate was defeated.

    The provisioner registered, read the target's own verification email from our
    sink, clicked the link, and logged in — proving the "confirm your email" gate
    stops nobody who controls any mail-receiving domain. An attacker mints unlimited
    *verified* accounts and reaches the authenticated surface (BOLA/IDOR/BFLA) the
    gate was meant to fence off. Proof-by-write is satisfied: the returned session is
    an independent observation, not a 200-oracle.
    """
    signup_url = bypass.get("signup_url", target)
    verify_url = bypass.get("verify_url", "")
    verify_code = bypass.get("verify_code", "")
    host = urlparse(signup_url).hostname or urlparse(target).hostname or ""
    # The gate is defeated either by clicking the mailed link or by reading and
    # submitting the mailed one-time code — describe whichever actually closed it.
    if verify_url:
        mechanism = ("the verification link the target mailed was read from a "
                     "controlled mailbox and clicked")
    else:
        mechanism = ("the one-time code the target mailed was read from a "
                     "controlled mailbox and submitted to the verify endpoint")
    return Finding(
        scanner="email_verify_bypass",
        category="broken-authentication",
        target=signup_url,
        host=host,
        endpoint=signup_url,
        name="Email-verification gate bypass on signup",
        description=(
            f"Registering at {signup_url} returned an 'email verification required' "
            f"response, but {mechanism}, yielding a live authenticated session. "
            "The gate only proves the registrant can receive mail at some address — "
            "not that they own a trusted one. An attacker with any mail-receiving "
            "domain scripts unlimited verified accounts and reaches every "
            "authenticated surface (BOLA/IDOR/BFLA) behind login."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["email-verify-bypass", "broken-authentication", "a07",
              "unrestricted-registration", "access-control"],
        remediation=(
            "Email verification alone is not an anti-automation control. Gate "
            "registration on a per-request CAPTCHA/challenge validated server-side, "
            "rate-limit account creation per source, and — where trust matters — "
            "restrict signup to allowlisted or corporate-verified email domains."
        ),
        raw={"template-id": "email-verify-bypass", "signup_url": signup_url,
             "verify_url": verify_url, "verify_code": verify_code},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[
            "email-verification-required",
            "verify-link-clicked-from-controlled-mailbox" if verify_url
            else "verify-code-submitted-from-controlled-mailbox",
            "authenticated-session-obtained",
        ]),
    )
def _unfronted_mirror_finding(
    host: str, base_url: str, apex: str, apex_waf: WafFingerprint
) -> Finding:
    """A sibling host serving the app with NO WAF while the apex IS WAF-fronted.

    This is a finding in its own right (it was the a reference target headline): an attacker
    bypasses every edge rule — rate-limit, payload filtering, bot-block — just by
    aiming at this host instead of the protected apex.
    """
    vendor = apex_waf.vendor or "a WAF"
    return Finding(
        scanner="host_fanout",
        category="exposure",
        target=base_url,
        host=host,
        endpoint=base_url,
        name=f"WAF-bypass mirror: {host} serves the app with no WAF",
        description=(
            f"The production apex '{apex}' is fronted by {vendor}, but the sibling "
            f"host '{host}' serves the application directly with NO WAF in front. An "
            f"attacker bypasses every edge protection (rate-limit, payload filtering, "
            f"bot-block) simply by targeting this host — the exact dev/staging-mirror "
            f"WAF bypass proven on dev-wp.* and dev-NN.* mirrors."
        ),
        severity=Severity.HIGH,
        cve_ids=[],
        tags=["waf-bypass", "exposure", "dev-mirror", "a05"],
        references=[],
        remediation=(
            "Put the same WAF/edge protection in front of every host that serves the "
            "application, or restrict non-prod mirrors to an allowlisted network / VPN."
        ),
        raw={"apex": apex, "apex_waf": apex_waf.vendor, "mirror_host": host},
        oracle_type=OracleType.CONTENT,
    )
def _origin_exposed_finding(
    target: str, apex: str, ip: str, scheme: str, apex_waf: WafFingerprint, shared: list[str]
) -> Finding:
    """HIGH: the WAF'd apex's origin server answers directly on a bare IP (edge bypass)."""
    vendor = apex_waf.vendor or "a WAF"
    return Finding(
        scanner="origin_exposure",
        category="exposure",
        target=target, host=ip, endpoint=f"{scheme}://{ip}/",
        name=f"WAF bypass: origin server reachable directly at {ip}",
        description=(
            f"The apex '{apex}' is fronted by {vendor}, but its origin answers the SAME "
            f"application directly at {scheme}://{ip}/ when requested with 'Host: {apex}', with NO "
            f"WAF in front (shared app markers: {', '.join(shared) or 'app-body match'}). Anyone who "
            "resolves this origin IP bypasses every edge protection — rate-limit, payload filtering, "
            "bot-block, IP ban — by aiming straight at it. The classic direct-to-origin WAF bypass."
        ),
        severity=Severity.HIGH, cvss=7.5,
        tags=["waf-bypass", "origin-exposure", "exposure", "a05"],
        remediation=(
            "Firewall the origin to accept traffic only from the WAF/CDN edge IP ranges (allowlist), "
            "and rotate the origin IP if it has leaked. Never expose the origin to the internet directly."
        ),
        raw={"apex": apex, "apex_waf": apex_waf.vendor, "origin_ip": ip,
             "scheme": scheme, "shared_markers": shared},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
    )
def _idor_finding(url: str, template: str, ids: list[int]) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="idor_sweep", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Unauthenticated sequential-id IDOR on {template}",
        description=(
            f"GET {template} returns HTTP 200 with distinct object data for consecutive "
            f"ids ({', '.join(map(str, ids))}) to an anonymous caller. Any visitor can "
            "enumerate every object by incrementing the id — a horizontal IDOR exposing "
            "other users' records with no authentication."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["idor", "bola", "a01", "unauthenticated", "enumeration"],
        remediation=(
            "Require authentication and verify the caller owns the requested object "
            "before returning it. Use unguessable identifiers (UUIDv4) for object references."
        ),
        raw={"url": url, "template": template, "confirmed_ids": ids},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"ids={ids}", "distinct_bodies", "no_auth"]),
    )
def _query_idor_finding(url: str, template: str, param: str, ids: list[int], role: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="idor_sweep", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Authenticated cross-user IDOR via query parameter '{param}' on {template}",
        description=(
            f"GET {template}?{param}=<id> returns HTTP 200 with DISTINCT object data for "
            f"consecutive '{param}' values ({', '.join(map(str, ids))}) when requested as "
            f"the authenticated role '{role}'. The server does not verify the caller owns "
            f"the object referenced by '{param}' — any logged-in user can enumerate every "
            "other user's data by incrementing this query parameter."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["idor", "bola", "a01", "query-parameter", "authenticated", role],
        remediation=(
            f"Verify '{param}' in the query string matches the authenticated caller's own "
            "identity (or that the caller has explicit authorization for that object) before "
            "returning data — never trust a client-supplied id in a query parameter."
        ),
        raw={"url": url, "template": template, "param": param, "confirmed_ids": ids, "role": role},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"ids={ids}", "distinct_bodies", param, role]),
    )
def _action_bola_finding(
    url: str, method: str, base_id: str, victim_id: str, attacker_role: str,
    status_code: int, readback,
) -> Finding:
    """Build the action-BOLA finding, severity set by cross-identity observation.

    ``readback`` is a ``ReadbackResult``: ``confirmed`` (an independent identity saw the
    effect) → CRIT; ``degraded`` (no second identity) or unconfirmed → HIGH/unverified.
    A 2xx on the attacker's own request is only ACKNOWLEDGEMENT — never proof — so a
    bare 2xx without cross-identity confirmation is capped at HIGH (proof-by-write rule).
    """
    host = urlparse(url).hostname or ""
    path = urlparse(url).path
    fp = "action-bola-" + hashlib.sha1(f"{method}|{url}|{victim_id}".encode()).hexdigest()[:12]
    if readback.confirmed:
        sev, status, cvss = Severity.CRITICAL, FindingStatus.CONFIRMED, 9.8
        name = f"Action-level BOLA: cross-tenant {method} on {path} (observed)"
        verdict = (
            f"an independent identity ('{readback.observer}') observed the effect of the "
            f"{method} — the object was mutated across the tenant boundary"
        )
        tags = ["bola", "idor", "action-bola", "write-bola", "a01",
                "broken-access-control", "authenticated", method.lower()]
        rb_state = "cross-identity-confirmed"
    else:
        sev, status, cvss = Severity.HIGH, FindingStatus.POTENTIAL, 7.1
        name = f"Cross-tenant {method} accepted on {path} (execution unverified)"
        if readback.degraded:
            verdict = (
                f"the {method} on another object returned HTTP {status_code}, but no second "
                "identity was available to observe the effect (import a 2nd role to confirm) — "
                "a 2xx is acknowledgement, not proof the write executed cross-tenant"
            )
            rb_state = "degraded-no-observer"
        else:
            verdict = (
                f"the {method} returned HTTP {status_code} but a read-back from an independent "
                "identity did NOT confirm the effect — the write may be queued, no-op, or "
                "silently rejected; verify manually"
            )
            rb_state = "cross-identity-unconfirmed"
        tags = ["bola", "idor", "action-bola", "write-bola", "unverified", "a01",
                "broken-access-control", "authenticated", method.lower()]
    return Finding(
        scanner="action_bola_sweep", category="access-control",
        target=url, host=host, endpoint=url,
        name=name,
        description=(
            f"As the authenticated role '{attacker_role}', a {method} aimed at object "
            f"'{victim_id}' (the caller's own object is '{base_id}') returned HTTP "
            f"{status_code}; {verdict}.\n\n"
            f"This is action-level BOLA — a state-changing operation on another tenant's "
            f"object with no ownership check. It has no read-BOLA twin, so the read-based "
            f"IDOR sweeps never surface it."
        ),
        severity=sev, cvss=cvss,
        tags=tags,
        remediation=(
            f"Enforce an ownership/authorization check on {method} {path} before mutating "
            "the referenced object — verify the caller owns (or is explicitly authorized "
            "for) the object id, never trust a client-supplied id on a write path."
        ),
        raw={
            "method": method, "url": url, "base_id": base_id, "victim_id": victim_id,
            "status_code": status_code, "attacker_role": attacker_role,
            "observer": readback.observer, "readback": rb_state,
        },
        oracle_type=OracleType.BINARY, finding_status=status,
        fingerprint=fp,
        evidence=Evidence(content_markers=[
            f"method={method}", f"victim_id={victim_id}", f"status={status_code}", rb_state,
        ]),
    )
def _admin_sweep_finding(url: str, template: str, identity: str, unauth: bool) -> Finding:
    host = urlparse(url).hostname or ""
    if unauth:
        name = f"Unauthenticated admin surface reachable at {template}"
        desc = (
            f"GET {template} returns rendered admin content (admin-UI markers or an "
            f"admin-shaped JSON body) with NO authentication — not a login page, not the "
            f"SPA catch-all shell. Anyone can reach this privileged endpoint directly."
        )
        tags = ["unauth-admin", "broken-access-control", "a01", "admin-sweep"]
    else:
        name = f"BFLA: low-privilege role '{identity}' reaches admin surface {template}"
        desc = (
            f"GET {template} returns admin content when requested as the low-privilege "
            f"role '{identity}', while anonymous does not — a broken function-level "
            f"authorization (vertical privilege escalation): a normal user reaches a "
            f"privileged admin function."
        )
        tags = ["bfla", "privesc", "broken-access-control", "a01", "admin-sweep", identity]
    return Finding(
        scanner="admin_diff_sweep", category="access-control",
        target=url, host=host, endpoint=url, name=name, description=desc,
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss, tags=tags,
        remediation=(
            "Enforce a server-side authorization check on every administrative route "
            "(not just the UI): verify the caller's role/permission before returning "
            "privileged content. Deny by default; never rely on the client hiding the link."
        ),
        raw={"url": url, "template": template, "identity": None if unauth else identity,
             "unauth": unauth},
        oracle_type=OracleType.CONTENT, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["admin-content", identity]),
    )
def _credential_minting_finding(url: str, field: str, role_a: str, role_b: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="credential_minting_idor", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Credential-minting IDOR: POST {url} issues an artifact for ANY '{field}'",
        description=(
            f"POST {url} accepts '{field}' in the request body and mints a working "
            f"access artifact (token/deep-link/OTP) for the id supplied — role "
            f"'{role_a}' successfully minted an artifact for role '{role_b}''s account "
            "by simply passing its id. This is sharper than an ordinary IDOR: the "
            "endpoint doesn't leak a record, it issues a credential that grants access "
            "to someone else's account outright."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["idor", "credential-minting", "account-takeover", "a01", field],
        remediation=(
            f"The server MUST verify '{field}' equals the authenticated caller's own id "
            "before minting any artifact — never trust a client-supplied target id for "
            "an operation that issues access. Treat these tokens as high-value "
            "authentication material: short TTL, one-time use, rate-limited."
        ),
        raw={"url": url, "field": field, "role_a": role_a, "role_b": role_b},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["credential-artifact-issued", field]),
    )
def _subresource_finding(url: str, status: int, *, unauth_read: bool) -> Finding:
    host = urlparse(url).hostname or ""
    if unauth_read:
        sev, cvss = Severity.HIGH, 7.5
        name = f"Unauthenticated sub-resource read: {urlparse(url).path}"
        desc = (f"GET {url} returned HTTP {status} with data and no authentication. This "
                "sub-route hangs off an object id and is reachable by any anonymous caller.")
        tags = ["idor", "access-control", "unauthenticated", "hidden-route"]
    else:
        sev, cvss = Severity.MEDIUM, 5.3
        name = f"Hidden sub-route discovered: {urlparse(url).path}"
        desc = (f"GET {url} returned HTTP {status} (Method Not Allowed) — the route exists "
                "with other (write) methods that were not linked anywhere. Verify its "
                "authorization for POST/PATCH/DELETE.")
        tags = ["recon", "hidden-route", "attack-surface"]
    return Finding(
        scanner="subresource_probe", category="access-control",
        target=url, host=host, endpoint=url, name=name, description=desc,
        severity=sev, cvss=cvss, tags=tags,
        remediation="Authenticate and authorize every sub-resource, including ones not "
                    "in the API docs; enforce method-level access control.",
        raw={"url": url, "status": status, "unauth_read": unauth_read},
        oracle_type=OracleType.CONTENT, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"status={status}", f"path={urlparse(url).path}"]),
    )
def _webhook_finding(url: str, status: int) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="webhook_audit", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Payment/notification webhook may lack authentication: {urlparse(url).path}",
        description=(
            f"POST {url} with a structured payload (no signature) returned HTTP {status}. "
            "The handler may reach business logic without verifying the caller's identity. "
            "Could not obtain a decisive differential (bad-sig vs no-sig were not identical); "
            "manual verification recommended."
        ),
        severity=Severity.HIGH, cvss=7.5,
        tags=["webhook", "postback", "access-control", "payment", "unauthenticated"],
        remediation=(
            "Verify the provider's HMAC signature on every incoming webhook before "
            "processing; reject requests with missing or invalid signatures."
        ),
        raw={"url": url, "status": status, "payload": "[masked]"},
        oracle_type=OracleType.CONTENT, finding_status=FindingStatus.POTENTIAL,
        evidence=Evidence(content_markers=[f"status={status}", "no_sig", "no_auth"]),
    )
def _webhook_finding_confirmed(url: str, status: int, payload: bytes, sig_hdr: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="webhook_audit", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Webhook signature bypass: handler accepts forged callbacks — {urlparse(url).path}",
        description=(
            f"POST {url} returned HTTP {status} for BOTH a deliberately-invalid "
            f"{sig_hdr} header and for a request with no signature header at all. "
            "The server cannot distinguish a valid provider HMAC from a forged one — "
            "an attacker can fabricate payment-completed/approved callbacks to mark "
            "orders as paid or loans as approved without authorization. "
            "Non-destructive probe: amount=0, order_id=test-0."
        ),
        severity=Severity.HIGH, cvss=8.1,
        tags=["webhook", "postback", "access-control", "payment", "unauthenticated",
              "signature-bypass", "webhook-signature-bypass"],
        remediation=(
            "Verify the provider's HMAC signature before any business-logic processing. "
            "Reject requests with missing, malformed, or invalid signatures with HTTP 401/403."
        ),
        raw={"url": url, "status": status, "sig_header": sig_hdr, "payload": "[masked]",
             "oracle": "differential", "bad_sig_status": status, "no_sig_status": status},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[
            f"status={status}", "bad_sig_processed=true", "no_sig_processed=true",
            "no_distinction_between_valid_and_invalid_signature",
        ]),
    )
def _webhook_finding_credited(url: str, status: int, observation: str, status_url: str,
                              observer: Optional[str]) -> Finding:
    """CONFIRMED CRITICAL: a forged webhook was proven to post a REAL credit, observed
    cross-identity (not a bare 2xx ack). This is the dojim from the HIGH signature-bypass."""
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="webhook_audit", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Forged payment webhook posts a real credit (cross-identity confirmed) — {urlparse(url).path}",
        description=(
            f"POST {url} with a forged/unsigned provider payload was not merely accepted "
            f"(HTTP {status}) — an INDEPENDENT identity ({observer or 'second account'}) then "
            f"read the order/balance state at {status_url} and observed it flip to a credited "
            f"state that was absent before the forge. This proves an attacker can fabricate "
            f"payment-completed callbacks and post real credits / mark orders paid without "
            f"authorization — the acknowledged-only signature bypass, dojimed to a proven credit.\n\n"
            f"Cross-identity observation: {observation}"
        ),
        severity=Severity.CRITICAL, cvss=9.3,
        tags=["webhook", "postback", "access-control", "payment", "unauthenticated",
              "signature-bypass", "payment-forge", "credit-confirmed", "poc-confirmed", "a01"],
        remediation=(
            "Verify the provider's HMAC signature before any balance/order mutation, and make "
            "credit posting idempotent + server-authoritative on amount. Reject missing/invalid "
            "signatures with 401/403 BEFORE business logic runs."
        ),
        raw={"url": url, "status": status, "status_url": status_url, "observer": observer,
             "oracle": "cross-identity-credit-flip"},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(resp_status=status, content_markers=[
            "forged_webhook_accepted", "cross_identity_credit_flip_observed", status_url,
        ]),
    )


def _cross_host_finding(dev_url: str, prod_url: str, same_body: bool) -> Finding:
    return Finding(
        scanner="cross_host_idor", category="access-control",
        target=prod_url, host=urlparse(prod_url).hostname or "", endpoint=prod_url,
        name=f"Cross-host exposure / WAF bypass: {urlparse(prod_url).path}",
        description=(
            f"The object at {dev_url} (dev/staging) is also served by its production twin "
            f"{prod_url} with HTTP 200"
            + (" and an identical body" if same_body else "")
            + ". The two hosts share a backing store while only one is behind the WAF, so the "
            "production protection can be bypassed by hitting the same API route on the dev host "
            "(or vice-versa)."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["idor", "waf-bypass", "cross-host", "access-control", "a01"],
        remediation=(
            "Put every host that shares the production data store behind the same "
            "authentication/WAF, or isolate dev/staging data entirely."
        ),
        raw={"dev_url": dev_url, "prod_url": prod_url, "identical_body": same_body},
        oracle_type=OracleType.DIFFERENTIAL, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(differential={
            "control": {"phase": "dev", "url": dev_url, "status": 200},
            "test": {"phase": "prod", "url": prod_url, "status": 200, "identical": same_body},
            "repeats": 1, "confidence": 0.9,
        }),
    )
def _create_scale_finding(url: str, max_id: int, keys: list[str]) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="create_scale", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Unauthenticated object creation reveals scale (id={max_id})",
        description=(
            f"POST {url} created an object with no authentication and returned id={max_id}. "
            "The id is sequential, so it also reveals the total object count — the blast "
            "radius of any sequential-id IDOR on this resource (~{max_id} records). A test "
            "object was created; delete it if a cleanup route exists."
        ),
        severity=Severity.HIGH, cvss=7.5,
        tags=["idor", "scale", "unauthenticated", "create", "staging"],
        remediation=(
            "Require authentication for object creation; do not expose sequential ids that "
            "leak total record counts."
        ),
        raw={"url": url, "max_id": max_id, "response_keys": keys,
             "cleanup": "delete the object created by this probe"},
        oracle_type=OracleType.CONTENT, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"id={max_id}", "no_auth", "created"]),
    )
def _bucket_secret_finding(file_url: str, bucket_host: str, matched: list[str]) -> Finding:
    """CRITICAL: credential material inside a file in a publicly-listable bucket."""
    host = urlparse(file_url).hostname or bucket_host
    return Finding(
        scanner="s3_bucket_exposure",
        category="secret-exposure",
        target=file_url, host=host, endpoint=file_url,
        name=f"Secrets in public bucket file: {urlparse(file_url).path}",
        description=(
            f"The publicly-listable bucket file {file_url!r} contains credential material "
            f"({', '.join(matched[:5])}). Anyone can download it anonymously. Raw values are "
            "NOT stored — only the pattern type is reported. Treat every matched credential as "
            "compromised and rotate it."
        ),
        severity=Severity.CRITICAL, cvss=9.6,
        tags=["cloud-storage", "public-bucket", "credential-exposure", "s3", "a05"],
        remediation=(
            "Make the bucket private (Block Public Access), remove the leaked file, and rotate "
            "every exposed credential. Never store credentials / backups in a public bucket."
        ),
        raw={"url": file_url, "patterns_matched": matched},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=matched[:5]),
    )
def _unauth_write_finding(method: str, url: str, status: int, note: str) -> Finding:
    """Build a BOLA-write finding for an unauthenticated write endpoint."""
    host = urlparse(url).hostname or ""
    sev = Severity.CRITICAL if status in (200, 201, 204) else Severity.HIGH
    return Finding(
        scanner="unauth_write",
        category="access-control",
        target=url,
        host=host,
        endpoint=url,
        name=f"Unauthenticated {method} accepted on {urlparse(url).path}",
        description=(
            f"{method} {url} returned HTTP {status} without any authentication — {note}. "
            "This is a BOLA/Broken Function-Level Authorization (BFLA) finding: "
            "the server accepts write operations from anonymous callers."
        ),
        severity=sev,
        cvss=sev.baseline_cvss,
        tags=["bola", "bfla", "unauthenticated", "write", "access-control"],
        remediation=(
            "Add authentication middleware to all write endpoints. "
            "Verify the caller owns the resource before processing the write. "
            "Never rely on the client to withhold a write request — enforce it server-side."
        ),
        raw={"method": method, "url": url, "status": status, "note": note},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"method={method}", f"status={status}", "no_auth_header"]),
    )
def _file_upload_finding(
    endpoint: str, stored_url: str, field: str, payload: dict, get_resp
) -> Optional[Finding]:
    """Apply the read-back oracle to a fetched stored file; build a finding or None.

    RCE   — an executed-code proof (marker+product with no PHP tags) is in the body.
    XSS   — our ``<script>`` + marker are served under an html/svg content-type.
    upload— the file comes back byte-identical at a public URL (stored, retrievable),
            but neither executed nor rendered; still an unrestricted-upload misconfig.
    """
    host = urlparse(stored_url).hostname or urlparse(endpoint).hostname or ""
    body = get_resp.text or ""
    ct = (get_resp.headers.get("content-type") or "").lower()
    kind = payload["kind"]
    common = dict(
        scanner="file_upload",
        category="misconfiguration",
        target=endpoint,
        host=host,
        endpoint=stored_url,
        finding_status=FindingStatus.CONFIRMED,
    )

    # --- RCE: uploaded server-side code executed on read-back ------------------
    proof = payload.get("exec_proof")
    if proof and proof in body and "<?php" not in body:
        return Finding(
            **common,
            name=f"Remote code execution via file upload ({urlparse(endpoint).path})",
            description=(
                f"A '{payload['ext']}' file uploaded via field '{field}' to {endpoint} "
                f"is served from {stored_url} and EXECUTED server-side: the response "
                f"contains the computed proof '{proof}' that only appears if the uploaded "
                "PHP ran. An attacker can upload a web shell for full remote code "
                "execution on the host."
            ),
            severity=Severity.CRITICAL,
            cvss=Severity.CRITICAL.baseline_cvss,
            tags=["file-upload", "rce", "webshell", "a05", "unrestricted-upload"],
            remediation=(
                "Store uploads outside the web root (or on a separate, no-exec domain); "
                "disable script execution in the upload directory; validate by content "
                "(magic bytes) not extension; and rename files to a server-generated id."
            ),
            raw={"endpoint": endpoint, "stored_url": stored_url, "field": field,
                 "kind": kind, "proof": proof},
            oracle_type=OracleType.CONTENT,
            evidence=Evidence(content_markers=[f"exec_proof={proof}", f"field={field}"]),
        )

    marker = payload.get("marker", "")
    has_script = "<script>" in body and (marker in body if marker else True)
    renderable = "html" in ct or "svg" in ct

    # --- Stored XSS: attacker HTML/SVG served under a renderable type ----------
    if kind in ("svg_xss", "html_xss") and has_script and renderable:
        return Finding(
            **common,
            name=f"Stored XSS via file upload ({urlparse(endpoint).path})",
            description=(
                f"A '{payload['ext']}' file uploaded via field '{field}' to {endpoint} "
                f"is served from {stored_url} with Content-Type '{ct}' and the injected "
                "<script> intact. Navigating a victim to the file executes attacker "
                "JavaScript in the target's origin (session theft, account takeover)."
            ),
            severity=Severity.HIGH,
            cvss=Severity.HIGH.baseline_cvss,
            tags=["file-upload", "stored-xss", "a03", "unrestricted-upload"],
            remediation=(
                "Serve user uploads from a separate sandbox origin with "
                "Content-Disposition: attachment and X-Content-Type-Options: nosniff; "
                "never return user files under text/html or image/svg+xml on the app origin."
            ),
            raw={"endpoint": endpoint, "stored_url": stored_url, "field": field,
                 "kind": kind, "content_type": ct},
            oracle_type=OracleType.CONTENT,
            evidence=Evidence(content_markers=[f"content_type={ct}", "script_intact",
                                               f"field={field}"]),
        )

    # --- Unrestricted upload: file stored & publicly retrievable (not run) -----
    if marker and marker in body:
        return Finding(
            **common,
            name=f"Unrestricted file upload ({urlparse(endpoint).path})",
            description=(
                f"A '{payload['ext']}' file uploaded via field '{field}' to {endpoint} "
                f"is stored and publicly retrievable byte-for-byte at {stored_url} "
                f"(Content-Type '{ct}'). The server enforces no extension/content policy; "
                "if any handler on the origin executes this type, it escalates to RCE."
            ),
            severity=Severity.MEDIUM,
            cvss=Severity.MEDIUM.baseline_cvss,
            tags=["file-upload", "unrestricted-upload", "a05"],
            remediation=(
                "Enforce an allow-list of extensions/content-types, validate magic bytes, "
                "rename to a server-generated id, and store outside the web root."
            ),
            raw={"endpoint": endpoint, "stored_url": stored_url, "field": field,
                 "kind": kind, "content_type": ct},
            oracle_type=OracleType.BINARY,
            evidence=Evidence(content_markers=[f"retrievable={stored_url}", f"field={field}"]),
        )
    return None
def _sentry_dsn_finding(url: str) -> Finding:
    """Finding for a Sentry DSN shipped in an unauthenticated response (event injection)."""
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="credential_scan",
        category="secret-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"Sentry DSN exposed (event injection): {urlparse(url).path}",
        description=(
            f"The unauthenticated response from {url} exposes a Sentry DSN. The DSN is the "
            "ingestion credential for the org's Sentry project — anyone holding it can forge "
            "arbitrary error events (log spoofing, phishing links planted in issue titles seen "
            "by staff) and exhaust the ingestion quota to blind real monitoring. The raw DSN "
            "value is NOT stored; only the match is reported."
        ),
        severity=Severity.HIGH,
        cvss=7.1,
        tags=["secret-exposure", "sentry", "dsn", "event-injection", "unauthenticated"],
        remediation=(
            "Treat the DSN as a secret to the extent possible: use a server-side tunnel / "
            "relay rather than shipping the raw DSN client-side, enable Sentry's inbound-data "
            "filters and rate limits, and rotate the DSN. Never return it from a JSON config API."
        ),
        raw={"url": url, "secret": "sentry-dsn"},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["sentry-dsn", "unauthenticated"]),
    )
def _bulk_credential_dump_finding(url: str, count: int, role: Optional[str] = None) -> Finding:
    host = urlparse(url).hostname or ""
    who = f"the authenticated role '{role}'" if role else "an unauthenticated caller"
    return Finding(
        scanner="credential_scan",
        category="pii-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"{'Authenticated' if role else 'Unauthenticated'} bulk credential dump: "
             f"{urlparse(url).path}",
        description=(
            f"The response from {url}, requested as {who}, contains {count} account "
            "records each carrying a password/hash field — a full user-table dump. "
            "The raw values are NOT stored; only the count is reported. Every listed "
            "account is compromised."
        ),
        severity=Severity.CRITICAL,
        cvss=9.8,
        tags=["credential-exposure", "pii", "account-takeover"]
             + (["authenticated", role] if role else ["unauthenticated"]),
        remediation=(
            "Require authentication and authorization on this endpoint; a debug/list "
            "route must never return password material. Never store or return "
            "plaintext passwords — hash with a slow KDF and exclude the field from "
            "serializers. Rotate all exposed credentials."
        ),
        raw={"url": url, "password_records": count, "role": role},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"password_fields={count}",
                                           role or "unauthenticated"]),
    )
def _bulk_pii_dump_finding(
    url: str, hits: int, has_national_id: bool, role: Optional[str] = None,
) -> Finding:
    """Finding for a response leaking a MULTI-RECORD PII table.

    Distinct from the credential dump: no password/token material, but many personal
    records (names, birthdays, phones, contacts, and sometimes internal comments /
    national IDs) exposed — a privacy/GDPR-class breach. ``role`` is set when this
    was reached via an AUTHENTICATED role rather than anonymously: a privileged role
    legitimately seeing bulk PII for records it owns/administers is expected, but a
    LOW-privilege role seeing it is the excessive-data-exposure (BOPLA) class —
    the caller decides severity by which role triggered it.
    """
    host = urlparse(url).hostname or ""
    critical = has_national_id or hits >= _PII_MASS_SCALE
    who = f"the authenticated role '{role}'" if role else "an anonymous caller"
    return Finding(
        scanner="credential_scan",
        category="pii-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"{'Authenticated' if role else 'Unauthenticated'} bulk PII exposure: "
             f"{urlparse(url).path}",
        description=(
            f"The response from {url}, requested as {who}, carries a multi-record "
            f"table of personal data ({hits} sensitive PII field occurrences"
            + (", including national-ID / financial fields" if has_national_id else "")
            + "). Raw values are NOT stored; only the field-hit count is reported."
        ),
        severity=Severity.CRITICAL if critical else Severity.HIGH,
        cvss=8.6 if critical else 7.5,
        tags=["pii", "data-exposure", "privacy", "bopla"]
             + (["authenticated", role] if role else ["unauthenticated"]),
        remediation=(
            "Require authentication and per-object authorization on this endpoint. If a "
            "subset must be public, return only non-personal display fields via a strict "
            "serializer allow-list — never birthdays, contacts, internal comments, or IDs."
        ),
        raw={"url": url, "pii_field_hits": hits, "has_national_id": has_national_id,
             "role": role},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"pii_field_hits={hits}", role or "unauthenticated"]),
    )
def _plaintext_password_finding(url: str, role: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="credential_scan",
        category="pii-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"Plaintext password returned in API response: {urlparse(url).path}",
        description=(
            f"The response from {url}, requested as the authenticated role '{role}', "
            "contains a password-shaped field whose value does not look like a hash "
            "(no bcrypt/argon2/sha prefix or digest shape) — the API is returning "
            "plaintext (or reversibly-encoded) passwords. Every account whose password "
            "reaches this endpoint is fully compromised. The raw value is NOT stored; "
            "only the fact that a non-hash value was present is reported."
        ),
        severity=Severity.CRITICAL,
        cvss=9.8,
        tags=["credential-exposure", "plaintext-password", "authenticated", "a02", role],
        remediation=(
            "Never store or serialize plaintext passwords. Hash with a slow KDF "
            "(bcrypt/argon2/scrypt) at registration time, and exclude the password "
            "field entirely from every API serializer/DTO — not just the public ones. "
            "Rotate every credential that has ever been returned by this endpoint."
        ),
        raw={"url": url, "role": role},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["plaintext-password", role]),
    )
def _seated_session_finding(role_name: str, result, target: str, host: str) -> Finding:
    """Info finding recording that a confirmed credential was seated as a live role."""
    return Finding(
        scanner="secret_chain", category="access-control",
        target=target, host=host, endpoint=result.endpoint or target,
        name=f"Behind-login session seated from chained credential ({host})",
        description=(
            f"The confirmed {result.secret_type} was seated as live role "
            f"'{role_name}' — the authenticated authz stages (BOLA/BFLA/mass-assign) "
            f"now run behind login as this identity instead of anonymously. Method: "
            f"{result.method}."
        ),
        severity=Severity.INFO, oracle_type=OracleType.CONTRACT,
        tags=["secret-chain", "cred-reuse", "session-seated", "access-control"],
        raw={"role": role_name, "method": result.method, "secret_type": result.secret_type},
    )
def _secret_chain_finding(result, target: str, host: str) -> Finding:
    """Create a CONFIRMED CRITICAL finding for a successfully chained leaked credential."""
    name_map = {
        "jwt_signing_key": f"JWT signing key in JS → forged token accepted: {result.endpoint}",
        "oauth_client_secret": f"OAuth client_secret in JS → access_token issued: {result.endpoint}",
        "raw_bearer": f"Leaked bearer token in JS → live session accepted: {result.endpoint}",
        "supabase_anon": f"Supabase anon key in JS → self-signup session minted: {result.endpoint}",
    }
    tags_map = {
        "jwt_signing_key": ["secret-chain", "jwt", "auth-bypass", "credential-exposure", "js-leak"],
        "oauth_client_secret": ["secret-chain", "oauth", "auth-bypass", "credential-exposure", "js-leak"],
        "raw_bearer": ["secret-chain", "session-token", "auth-bypass", "credential-exposure", "js-leak"],
        "supabase_anon": ["secret-chain", "supabase", "unrestricted-registration", "auth-bypass", "js-leak"],
    }
    # Per-type phrasing of what the leaked credential bought.
    phrase_map = {
        "jwt_signing_key": (
            "A JWT signing key found in a public JS bundle was used to forge a signed "
            "JWT token that was accepted by an authenticated API endpoint"),
        "oauth_client_secret": (
            "An OAuth client_secret found in a public JS bundle was used to obtain a "
            "live access_token at the target's OAuth token endpoint"),
        "raw_bearer": (
            "A live bearer token found in a public JS bundle was replayed and accepted "
            "by an authenticated API endpoint (differential-confirmed against no-auth)"),
        "supabase_anon": (
            "A Supabase anon key found in a public JS bundle was used to self-register "
            "via GoTrue, which minted a real authenticated user session"),
    }
    phrase = phrase_map.get(
        result.secret_type,
        f"A leaked {result.secret_type} found in a public JS bundle was chained into access")
    return Finding(
        scanner="secret_chain", category="secrets",
        target=target, host=host, endpoint=result.endpoint or target,
        name=name_map.get(result.secret_type, f"Credential chain confirmed: {result.secret_type}"),
        description=(
            f"{phrase} ({result.masked}): {result.evidence}. "
            "An unauthenticated attacker can exploit this to gain authenticated access."
        ),
        severity=Severity.CRITICAL, cvss=9.8,
        tags=tags_map.get(result.secret_type, ["secret-chain", "credential-exposure"]),
        remediation=(
            "Immediately rotate the leaked credential. Move all secrets to server-side "
            "environment variables — never include them in client-side JS bundles."
        ),
        raw={
            "secret_type": result.secret_type,
            "masked": result.masked,
            "method": result.method,
            "evidence": result.evidence,
            "endpoint": result.endpoint,
            "chain_confirmed": True,
        },
        oracle_type=OracleType.BINARY, finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[
            f"chain={result.method}",
            f"endpoint={result.endpoint}",
            "chain_confirmed=true",
        ]),
    )
def _authz_bypass_finding(
    url: str, base_status: int, kind: str, technique: str, bypass_status: int
) -> Finding:
    """Build a Critical access-control-bypass finding for a defeated 401/403."""
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="authz_bypass",
        category="access-control",
        target=url,
        host=host,
        endpoint=url,
        name=f"Access-control bypass on {urlparse(url).path} ({kind} trick)",
        description=(
            f"GET {url} returns HTTP {base_status} to an anonymous caller, but the same "
            f"resource is served (HTTP {bypass_status}) when the request is altered with a "
            f"{kind} trick ('{technique}'). A front proxy / WAF enforces the ACL on the literal "
            "path/headers while the origin does not re-check authorization — the deny can be "
            "skipped entirely."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["access-control", "authz-bypass", "waf-bypass", "a01", kind],
        remediation=(
            "Enforce authorization at the origin/application layer, not only at the proxy. "
            "Canonicalize the request path before the ACL check and ignore client-supplied "
            "routing headers (X-Original-URL, X-Rewrite-URL, X-Forwarded-*) unless from a trusted hop."
        ),
        raw={"url": url, "base_status": base_status, "bypass_status": bypass_status,
             "kind": kind, "technique": technique},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(differential={
            "control": {"phase": "anonymous", "status": base_status},
            "test": {"phase": kind, "technique": technique, "status": bypass_status},
            "repeats": 1, "confidence": 0.9,
        }),
    )
def _vite_source_finding(target: str, base: str, src_url: str, inline_map: bool) -> Finding:
    """HIGH: a Vite/webpack dev server serving raw pre-bundled source in production."""
    host = urlparse(base).hostname or ""
    return Finding(
        scanner="sourcemap_exposure",
        category="information-disclosure",
        target=target, host=host, endpoint=src_url,
        name=f"Dev server / unbundled source exposed: {urlparse(src_url).path}",
        description=(
            f"{src_url!r} serves raw pre-bundled application source"
            + (" with an inline base64 source map" if inline_map else "")
            + ". A Vite/webpack dev server left reachable in production hands an attacker the "
            "full original source — internal routes, business logic and build-time secrets — "
            "the same exposure as a leaked .map file, but shipped inline so the .map probe misses it."
        ),
        severity=Severity.HIGH, cvss=7.5,
        tags=["source-map", "dev-server", "information-disclosure", "a05", "frontend", "vite"],
        remediation=(
            "Never expose the Vite/webpack dev server in production — serve the built, minified "
            "bundle (`vite build`) behind your edge, and block /src/ and /@vite/ paths."
        ),
        raw={"url": src_url, "inline_source_map": inline_map, "dev_server": True},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
    )
def _ssrf_post_body_finding(
    url: str, field: str, probe: str, oracle: str, status: int,
    *, oast_correlation_id: Optional[str] = None, oast_protocol: Optional[str] = None,
) -> Finding:
    host = urlparse(url).hostname or ""
    blind = oracle == "oast-callback"
    return Finding(
        scanner="ssrf_post_body",
        category="ssrf",
        target=url,
        host=host,
        endpoint=url,
        name=(
            f"Blind SSRF (out-of-band) via POST body field '{field}': {urlparse(url).path}"
            if blind else
            f"SSRF via POST body field '{field}': {urlparse(url).path}"
        ),
        description=(
            f"POST {url} with a JSON body containing '{field}': '{probe}' — the server "
            f"attempted an outbound request to our probe URL (oracle: {oracle}, "
            f"HTTP {status}). An attacker can probe internal services (metadata APIs, "
            "Redis, Elasticsearch, internal admin panels) or exfiltrate cloud credentials."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["ssrf", "server-side-request-forgery", "a10", "injection"],
        remediation=(
            "Validate and allowlist URLs accepted in POST bodies against known safe "
            "destinations; reject private/link-local IP ranges (RFC1918 + 169.254/16 + "
            "::1/128). Use a dedicated HTTP egress proxy that enforces the allowlist."
        ),
        raw={"url": url, "field": field, "probe": probe, "oracle": oracle, "status": status},
        oracle_type=OracleType.OAST if blind else OracleType.CONTENT,
        finding_status=FindingStatus.POTENTIAL if blind else FindingStatus.CONFIRMED,
        evidence=(
            Evidence(oast_correlation_id=oast_correlation_id, oast_protocol=oast_protocol)
            if blind else Evidence()
        ),
    )
def _register_privesc_finding(url: str, field: str, priv_value: object) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="register_privesc",
        category="access-control",
        target=url,
        host=host,
        endpoint=url,
        name=f"Mass-assignment privilege escalation via public signup ({field})",
        description=(
            f"The public registration endpoint {url} accepted a client-supplied "
            f"privileged field '{field}={priv_value!r}' and echoed the created account "
            "with it set. Anyone can self-register as an administrator (open "
            "registration → admin). A control registration without the field did not "
            "receive the privilege, so this is a real mass-assignment flaw, not a "
            "server default."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["massassign", "privilege-escalation", "broken-access-control",
              "unauthenticated", "register"],
        remediation=(
            "Whitelist the fields signup accepts (username/email/password only). Never "
            "bind request bodies straight onto the user model; set role/privilege "
            "server-side, never from client input."
        ),
        raw={"url": url, "field": field, "privileged_value": priv_value},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=[f"{field}={priv_value}", "reflected_in_signup_response"]),
    )
def _privileged_register_finding(url: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="register_privesc", category="access-control",
        target=url, host=host, endpoint=url,
        name=f"Publicly reachable privileged-role registration endpoint: {urlparse(url).path}",
        description=(
            f"POST {url} — a DEDICATED registration endpoint for a privileged role "
            "(not the normal public signup) — accepted an anonymous registration and "
            "created an account. Unlike ordinary mass-assignment-at-signup, no field "
            "smuggling was needed: the endpoint itself grants the privilege by being "
            "called at all. Every account created this way starts privileged."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["mass-assignment", "privilege-escalation", "broken-access-control",
              "unauthenticated", "register"],
        remediation=(
            "Remove or properly authenticate/authorize this endpoint — a route that "
            "mints a privileged account must require an existing admin's session, an "
            "invite token, or be removed entirely if it was a forgotten debug/setup route."
        ),
        raw={"url": url},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["dedicated-privileged-register-path"]),
    )
def _upload_traversal_finding(url: str, payload: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="upload_path_traversal", category="injection",
        target=url, host=host, endpoint=url,
        name=f"Path traversal via upload filename: {urlparse(url).path}",
        description=(
            f"POST {url} accepted a multipart filename containing a path-traversal "
            f"sequence ('{payload}') and the response echoed back content matching a "
            "known system file's signature — the server does not sanitize the "
            "client-supplied filename before using it on disk. Depending on the write "
            "path this can read arbitrary files or, on the write side, overwrite "
            "another user's uploaded file."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["lfi", "path-traversal", "file-upload", "injection", "a03"],
        remediation=(
            "Never use a client-supplied filename to build a filesystem path. Generate "
            "a random/hashed filename server-side, store the original name only as "
            "metadata, and normalize/reject any path-traversal sequence defensively "
            "even so."
        ),
        raw={"url": url, "payload": payload},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["upload-filename-traversal", "file-signature-echoed"]),
    )
def _upload_content_type_finding(upload_url: str, served_url: str, content_type: str) -> Finding:
    host = urlparse(upload_url).hostname or ""
    return Finding(
        scanner="upload_content_type_trust", category="injection",
        target=upload_url, host=host, endpoint=upload_url,
        name=f"Stored XSS via upload Content-Type trust: {urlparse(upload_url).path}",
        description=(
            f"POST {upload_url} accepted a file uploaded with Content-Type: text/html, "
            f"and it is served back from {served_url} with Content-Type: {content_type} — "
            "the browser will EXECUTE it as HTML/JS on the platform's own origin. Any "
            "authenticated user can host a phishing page or session-stealing script "
            "indistinguishable from the real site."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["stored-xss", "file-upload", "content-type-trust", "a03"],
        remediation=(
            "Validate and FORCE the Content-Type server-side (never trust the client's "
            "declared type); reject text/html, image/svg+xml, text/javascript for "
            "upload types that don't need them. Serve uploads from an isolated domain "
            "with no session cookies, and rename files to a random hash server-side."
        ),
        raw={"upload_url": upload_url, "served_url": served_url, "content_type": content_type},
        oracle_type=OracleType.BINARY,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["content-type-trust", content_type]),
    )
def _orm_error_finding(url: str, method: str, field: str, matched: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="orm_error_disclosure", category="misconfiguration",
        target=url, host=host, endpoint=url,
        name=f"ORM schema disclosure via invalid enum: {method} {urlparse(url).path}",
        description=(
            f"Sending an invalid value for '{field}' to {method} {url} triggered an "
            f"unhandled ORM/validation exception ('{matched}') that reached the "
            "response body — leaking internal field names, relation structure, and/or "
            "a stack trace. This gives an attacker a map of the database schema and "
            "confirms the ORM/framework in use, narrowing further attacks."
        ),
        severity=Severity.MEDIUM, cvss=5.3,
        tags=["information-disclosure", "orm", "stack-trace", "a05"],
        remediation=(
            "Catch ORM/validation exceptions and return a generic 400 with no internal "
            "detail. Disable framework debug/verbose-error modes in production "
            "(NODE_ENV=production, DEBUG=False, etc.)."
        ),
        raw={"url": url, "method": method, "field": field},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["orm-error-leaked", field]),
    )
def _state_changing_get_finding(url: str, template: str, declared_method: str, role: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="state_changing_get", category="csrf",
        target=url, host=host, endpoint=url,
        name=f"State-changing action reachable via plain GET: {template}",
        description=(
            f"{template} is declared/discovered as {declared_method}, but a plain "
            f"GET to {url} (authenticated as role '{role}') also returned a 2xx "
            "substantive response. If this endpoint actually performs the action on "
            "GET, it can be triggered by a bare link, an <img> tag, or a prefetch — "
            "CSRF with no form and no JS required. NOT independently confirmed that "
            "state actually changed (some frameworks show a confirmation page on GET) "
            "— verify manually before reporting as exploited."
        ),
        severity=Severity.HIGH, cvss=6.5,
        tags=["csrf", "state-changing-get", "access-control", "unverified"],
        remediation=(
            "State-changing actions must never be reachable via GET (which browsers/"
            "proxies/crawlers prefetch and cache). Use POST/PUT/PATCH/DELETE with a "
            "CSRF token, and reject GET on these routes outright."
        ),
        raw={"url": url, "template": template, "declared_method": declared_method, "role": role},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.POTENTIAL,
        evidence=Evidence(content_markers=["state-changing-get", declared_method, role]),
    )
def _reset_no_verify_finding(reset_url: str, role: str, id_field: str, pw_field: str) -> Finding:
    host = urlparse(reset_url).hostname or ""
    return Finding(
        scanner="reset_no_verify", category="account-takeover",
        target=reset_url, host=host, endpoint=reset_url,
        name=f"Password reset accepted with NO token verification: {urlparse(reset_url).path}",
        description=(
            f"POST {reset_url} with '{id_field}' (account identifier) and '{pw_field}' "
            "(the new password) — with NO reset token/code in the request at all — "
            "overwrote the account's password immediately, confirmed by a subsequent "
            f"successful login as that account (test role '{role}', a leo-provisioned "
            "throwaway identity — no real account was touched). Anyone who knows or "
            "guesses an account's email/username can take it over in one request."
        ),
        severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
        tags=["account-takeover", "password-reset", "broken-authentication", "a07"],
        remediation=(
            "Never accept a new password without first verifying a single-use, "
            "short-TTL token/code that was delivered out-of-band (email/SMS) for that "
            "specific account. The reset endpoint must require and validate that token "
            "before touching the password."
        ),
        raw={"url": reset_url, "role": role, "identifier_field": id_field,
             "new_password_field": pw_field},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(content_markers=["no-token-reset", "login-confirmed", role]),
    )
