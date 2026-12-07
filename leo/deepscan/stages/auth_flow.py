"""Deep-scan stage family: auth_flow.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.auth_flow import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse

import httpx

from ...auth import AuthError, AuthType
from ...defaultcreds import DefaultCredsScanner
from ...formcreds import attempt_form_default_creds
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity
from ...readback import confirm_credited_cross_identity, pick_observer
from ...reset_poison import ResetPoisonConfig, ResetPoisonScanner
from ...subdomain_recon import _all_hosts_from_job

#: Path hints for an order/payment/balance STATUS endpoint the credit-observe reads back.
_ORDER_STATUS_HINTS = (
    "order", "payment", "invoice", "transaction", "balance", "wallet",
    "billing", "subscription", "account", "purchase", "checkout",
)

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.auth_flow")

__all__ = [
    '_stage_webhook_audit',
    '_stage_default_creds',
    '_stage_privileged_register_probe',
    '_stage_register_privesc',
    '_stage_ratelimit',
    '_stage_user_enum',
    '_stage_state_changing_get',
    '_stage_reset_no_verify',
    '_stage_reset_poison',
]


def _order_status_url(webhook_url: str, endpoint_map) -> Optional[str]:
    """A same-host GET order/payment/balance status endpoint to read a credit back from.

    The credit-observe needs a piece of state that a forged webhook would change — an order
    status, a wallet balance. Returns the first such endpoint on the webhook's host, skipping
    the write-sink webhook/postback paths themselves. ``None`` = nothing to observe with (the
    finding then stays at HIGH — "credit unverified", never a fabricated CRIT)."""
    host = urlparse(webhook_url).hostname
    for e in getattr(endpoint_map, "endpoints", []) or []:
        pt = (getattr(e, "path_template", "") or "").lower()
        if not any(h in pt for h in _ORDER_STATUS_HINTS):
            continue
        if any(w in pt for w in ("webhook", "postback", "callback", "notify")):
            continue  # POST sink, not readable state
        examples = getattr(e, "examples", None) or []
        if examples and urlparse(examples[0]).hostname == host:
            return examples[0]
    return None


async def _stage_webhook_audit(
    job: "ScanJob", endpoint_map, role_manager: "RoleManager" = None,
) -> tuple[list[Finding], dict]:
    """Payment/notification webhooks that skip HMAC-signature authentication (Gap 6).

    DIFFERENTIAL oracle: sends a structured provider payload in two variants —
    (a) with a deliberately invalid signature header, (b) without a signature header.
    CONFIRMED (HIGH) only when both variants are processed (2xx/422, non-empty body) AND the
    server returns the same status for both (it cannot distinguish bad sig from no sig).
    A POTENTIAL is emitted when only variant (b) is processed.

    PAYMENT-CREDITED dojim: a signature-bypass is only ACK, not a proven credit. When a buyer
    identity + a readable order/balance endpoint exist, this snapshots that state BEFORE the
    forge and re-reads it cross-identity AFTER — a proven flip to a credited state upgrades the
    HIGH signature-bypass to a CRITICAL payment-forge (``_webhook_finding_credited``). No second
    identity / no status endpoint → it stays HIGH ("credit unverified"), never a fabricated CRIT.

    The catch-all guard (control twin at a random provider path) remains in place to
    prevent SPA 5xx catch-alls from firing (FP-1 regression).  Non-destructive:
    amount=0, order_id="test-0", no real transaction is triggered.
    """
    targets = _webhook_targets(endpoint_map)
    findings: list[Finding] = []
    probed = 0
    credited_count = 0
    headers_base = {"Content-Type": "application/json", "Accept": "application/json",
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        # Catch-all guard: probe a structure-matched control at a non-existent twin path.
        # If the control returns the same status as our candidate, the framework catch-alls
        # that URL shape — the route does not actually exist → skip.
        control_cache: dict[tuple[str, str], Optional[int]] = {}

        async def _control_status(url: str) -> Optional[int]:
            parts = urlparse(url)
            segs = parts.path.split("/")
            if len(segs) >= 2:
                segs[-2] = "vulnscan-nx-" + uuid.uuid4().hex[:8]
            key = (parts.netloc, segs[-1] if segs else "")
            if key in control_cache:
                return control_cache[key]
            probe = f"{parts.scheme}://{parts.netloc}{'/'.join(segs)}"
            result: Optional[int] = None
            try:
                r = await client.post(probe, content=b"{}", headers=headers_base, timeout=10.0)
                st = r.status_code
                result = st if (st in (200, 201, 202, 422) or st >= 500) else None
            except Exception:
                result = None
            control_cache[key] = result
            return result

        skipped_catchall = 0
        confirmed_count = 0
        for url in targets[:40]:
            provider = _webhook_provider_name(url)
            payload = _webhook_structured_payload(provider)
            sig_hdr = _webhook_sig_header(provider)

            # Credit-observe setup: if a buyer identity + a readable order/balance endpoint
            # exist, snapshot that state BEFORE forging so a later cross-identity re-read can
            # prove the forge posted a real credit (vs a bare 2xx ack). No-op otherwise.
            status_url: Optional[str] = None
            before_body = ""
            if role_manager is not None and pick_observer(role_manager, None) is not None:
                status_url = _order_status_url(url, endpoint_map)
                if status_url:
                    try:
                        observer = pick_observer(role_manager, None)
                        r0 = await role_manager.request_as(
                            observer, "GET", status_url, timeout=10.0, follow_redirects=False)
                        before_body = r0.text or "" if 200 <= r0.status_code < 300 else ""
                    except Exception:  # a failed baseline read just means no before-signal
                        before_body = ""

            control = await _control_status(url)

            # (a) Send structured payload with a DELIBERATELY INVALID signature header.
            hdrs_bad = {**headers_base, sig_hdr: "vulnscan_badsig_" + uuid.uuid4().hex[:8]}
            try:
                r_bad = await client.post(url, content=payload, headers=hdrs_bad, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            bad_st = r_bad.status_code

            # If the server rejects the bad signature → HMAC validation present → CLEAN.
            if bad_st in (401, 403, 404, 405, 301, 302):
                continue

            # Catch-all guard: if the non-existent twin returned the same status, the
            # route is a framework catch-all — not a real webhook handler.
            if control is not None and bad_st == control:
                skipped_catchall += 1
                continue

            bad_proc = _is_webhook_processed(r_bad)

            # (b) Send structured payload WITHOUT any signature header.
            try:
                r_none = await client.post(url, content=payload, headers=headers_base,
                                           timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            none_st = r_none.status_code
            none_proc = _is_webhook_processed(r_none)

            if not (bad_proc or none_proc):
                continue  # bare 5xx or empty response from both — not decisive

            # DIFFERENTIAL oracle: server processes both bad-sig and no-sig identically
            # → it cannot distinguish valid from invalid/absent signature → CONFIRMED.
            if bad_proc and none_proc and bad_st == none_st:
                # Dojim: try to observe a real credit cross-identity. A proven flip upgrades
                # the HIGH signature-bypass to a CRIT payment-forge; otherwise keep the HIGH.
                credited = None
                if role_manager is not None and status_url:
                    try:
                        credited = await confirm_credited_cross_identity(
                            role_manager, status_url, attacker=None, before_body=before_body)
                    except Exception as exc:  # observe failure never aborts the stage
                        logger.debug("webhook credit-observe failed for %s: %s", url, exc)
                if credited is not None and credited.confirmed:
                    findings.append(_webhook_finding_credited(
                        url, bad_st, credited.note, status_url, credited.observer))
                    credited_count += 1
                else:
                    findings.append(_webhook_finding_confirmed(url, bad_st, payload, sig_hdr))
                confirmed_count += 1
            elif none_proc:
                # Unsigned payload was processed but bad-sig wasn't equally handled —
                # still a POTENTIAL (sig header may not be required at all).
                findings.append(_webhook_finding(url, none_st))

    return findings, {"ok": True, "probed": probed, "candidates": len(targets),
                      "findings": len(findings), "confirmed": confirmed_count,
                      "credited_confirmed": credited_count,
                      "skipped_catchall": skipped_catchall}
async def _stage_default_creds(job: "ScanJob") -> tuple[list, dict]:
    """Default Basic-auth credentials on discovered admin/infra panels (ACTIVE).

    Tries a small set of well-known default pairs against Basic-auth-protected
    endpoints across all discovered hosts. A ``401 → 200`` flip — with a random
    pair held at ``401`` as the negative baseline — confirms admin access with zero
    false positives. This is what turns "a panel is reachable" (High) into "I am
    inside the admin panel" (Critical). Sends login attempts → active-gated.
    """
    hosts = _all_hosts_from_job(job)
    if not hosts:
        return [], {"ok": True, "skipped": "no hosts discovered", "findings": 0}
    findings: list = []
    stats: dict = {}
    try:
        result = await DefaultCredsScanner().run(job.job_id, job.target, hosts=hosts)
        findings.extend(result.findings)
        stats.update(result.stats)
    except Exception as exc:  # defensive: must not abort the chain
        stats["basic_auth_error"] = str(exc)

    # Form-login default-creds — the gap Basic-auth default-creds misses. Runs against the
    # exposed admin LOGIN forms admin_recon already surfaced (LOW/reach), turning "the panel
    # is reachable" into "admin/admin logs me in" (CRITICAL) with a garbage-pair control.
    form_findings, form_stat = await _form_default_creds(job)
    findings.extend(form_findings)
    stats["form_login"] = form_stat
    return findings, {"ok": True, "findings": len(findings), **stats}


def _login_exposed_urls(job: "ScanJob") -> list[str]:
    """The exposed admin LOGIN-form URLs admin_recon folded into the surface (reach-only)."""
    urls: list[str] = []
    for r in getattr(job, "results", []) or []:
        for f in getattr(r, "findings", []) or []:
            tags = [str(t).lower() for t in (getattr(f, "tags", None) or [])]
            if getattr(f, "scanner", "") == "admin_panel" and "login-exposed" in tags:
                u = getattr(f, "endpoint", None) or getattr(f, "target", None)
                if u:
                    urls.append(u)
    return list(dict.fromkeys(urls))


async def _form_default_creds(job: "ScanJob") -> tuple[list[Finding], dict]:
    """Try default pairs against exposed admin login FORMS; CRIT on a confirmed login."""
    urls = _login_exposed_urls(job)
    if not urls:
        return [], {"skipped": "no exposed login form", "findings": 0}
    findings: list[Finding] = []
    tried = 0
    async with httpx.AsyncClient(follow_redirects=False, timeout=8.0, verify=False) as client:  # noqa: S501
        for url in urls[:5]:
            tried += 1
            try:
                hit = await attempt_form_default_creds(client, url)
            except Exception:
                hit = None
            if not hit:
                continue
            findings.append(Finding(
                scanner="form_default_creds", category="broken-auth",
                target=job.target, host=urlparse(url).hostname or "", endpoint=url,
                name=f"Default credentials accept login on admin panel {urlparse(url).path}",
                description=(
                    f"The exposed admin login form at {url} accepted the default pair "
                    f"'{hit['username']}:{hit['password']}' — the response left the login page "
                    f"(HTTP {hit['status']}) while a garbage control pair did NOT, proving a real "
                    f"authenticated session, not a permissive 200. Direct admin takeover."
                ),
                severity=Severity.CRITICAL, cvss=9.8,
                tags=["default-creds", "broken-auth", "admin-panel", "a07", "poc-confirmed"],
                remediation=(
                    "Force a password change off all default/well-known credentials; put the "
                    "admin panel behind network ACLs / MFA; rate-limit and alert on admin logins."
                ),
                raw={"template-id": "form-default-creds", "url": url,
                     "username": hit["username"], "password_class": "default-pair",
                     "login_action": hit["action"]},
                oracle_type=OracleType.DIFFERENTIAL,
                finding_status=FindingStatus.CONFIRMED,
                evidence=Evidence(
                    resp_status=hit["status"],
                    content_markers=[f"default-creds:{hit['username']}", "garbage-control-failed"],
                ),
            ))
    return findings, {"tried": tried, "findings": len(findings)}
async def _stage_privileged_register_probe(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe curated privileged-role registration paths directly (Phase 1.5).

    Unlike ``_stage_register_privesc`` (mass-assignment field smuggled into the
    NORMAL /register endpoint the crawler already found), this targets a SEPARATE,
    dedicated path the crawler likely never discovered because nothing links to it
    (example.com: ``/register/administrator``). A 2xx account-creation response
    there — with no field-smuggling needed — is CRITICAL: the endpoint itself
    grants the privilege just by being called.
    """
    base = endpoint_map.base_url
    if not base:
        return [], {"ok": True, "skipped": "no base url", "findings": 0}
    candidates = _privileged_register_candidates(base)
    headers = {
        "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
    findings: list[Finding] = []
    probed = 0
    async with httpx.AsyncClient(
        follow_redirects=False, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        from ...identity_faker import fake_identity
        for url in candidates:
            probed += 1
            ident = fake_identity()
            username, email = ident.username, ident.email
            body = {"username": username, "email": email, "password": ident.password}
            try:
                resp = await client.post(url, json=body, headers=headers)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if not (200 <= resp.status_code < 300):
                continue
            try:
                data = resp.json()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            # Guard against a catch-all SPA/404 page returning 200 for every path:
            # require the body to plausibly reflect the account we just submitted.
            if not isinstance(data, dict):
                continue
            if not (_value_reflected(data, "username", username)
                    or _value_reflected(data, "email", email)):
                continue
            findings.append(_privileged_register_finding(url))
            break  # one confirmed dedicated-privileged-register path is enough
    return findings, {
        "ok": True, "probed": probed, "candidates": len(candidates), "findings": len(findings),
    }
async def _stage_register_privesc(
    job: "ScanJob", endpoint_map
) -> tuple[list, dict]:
    """Open-registration privilege escalation (ACTIVE write — creates throwaway accounts).

    Detects a public signup endpoint and submits a registration carrying a privileged
    field (``admin:true`` / ``role:admin`` / …). Deterministic differential oracle: the
    field is only flagged when the signup response echoes the created account with the
    privilege SET *and* a control registration without the field does not — so a server
    default (``role:user``) is never mistaken for privesc. This is the single most common
    real critical of this class (sotka, 99ballov, VAmPI BUG-4).
    """
    register_url = _detect_register_url(endpoint_map)
    if not register_url:
        return [], {"ok": True, "skipped": "no public register endpoint discovered", "findings": 0}

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
    findings: list = []
    probed = 0
    async with httpx.AsyncClient(follow_redirects=False, timeout=10.0, verify=False) as client:  # noqa: S501
        from ...identity_faker import fake_identity
        for field, priv_value in _REGISTER_PRIV_FIELDS:
            probed += 1
            _test_ident = fake_identity()
            base = {
                "username": _test_ident.username,
                "email": _test_ident.email,
                "password": _test_ident.password,
            }
            try:
                test = await client.post(register_url, json={**base, field: priv_value}, headers=headers)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if not (200 <= test.status_code < 300):
                continue
            if not _register_reflects_privilege(test, field, priv_value):
                continue
            # Control: is the privilege a server default (then it's not privesc)?
            _ctrl_ident = fake_identity()
            control = {
                "username": _ctrl_ident.username,
                "email": _ctrl_ident.email,
                "password": _ctrl_ident.password,
            }
            try:
                ctrl = await client.post(register_url, json=control, headers=headers)
                if 200 <= ctrl.status_code < 300 and _register_reflects_privilege(ctrl, field, priv_value):
                    continue  # server sets it for everyone — not a mass-assignment bug
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
            findings.append(_register_privesc_finding(register_url, field, priv_value))
            break  # one confirmed privilege field is enough

    return findings, {
        "ok": True, "findings": len(findings),
        "register_url": register_url, "fields_probed": probed,
    }
async def _stage_ratelimit(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """No brute-force throttle on login/OTP/promo endpoints (ACTIVE — request burst).

    Fires a short burst of deliberately-invalid requests at each sensitive endpoint
    and confirms only when none is throttled (no 429, no rate-limit header). This is
    a class the standalone detectors were dark on despite recurring across
    engagements (OTP brute, promo-code brute, unthrottled login).
    """
    from ...ratelimit import ratelimit_targets, scan_rate_limits
    targets = ratelimit_targets(endpoint_map)
    if not targets:
        return [], {"ok": True, "candidates": 0, "findings": 0,
                    "skipped": "no login/OTP/promo endpoints in surface"}
    base = getattr(endpoint_map, "base_url", "") or job.target
    return await scan_rate_limits(base, targets, job_id=job.job_id)
async def _stage_user_enum(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """Login endpoints that leak account existence (ACTIVE — wrong-password probes).

    Differential oracle with a twin-random negative baseline; non-intrusive (login
    only, always a wrong password → no account created, no email sent).
    """
    from ...userenum import scan_user_enum, userenum_targets
    urls = userenum_targets(endpoint_map)
    if not urls:
        return [], {"ok": True, "candidates": 0, "findings": 0,
                    "skipped": "no login endpoints in surface"}
    host = urlparse(job.target).hostname or ""
    return await scan_user_enum(job.target, urls, target_host=host, job_id=job.job_id)
async def _stage_state_changing_get(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Test whether a state-changing action also fires via a plain GET (Phase 2.3,
    ACTIVE — the GET request itself may perform the real action).

    Weaker oracle than most stages here: POTENTIAL, not CONFIRMED. A 2xx on GET
    proves the server didn't reject the wrong method, not that state actually
    changed — some frameworks legitimately serve a confirmation PAGE on GET and
    only mutate on the real verb. Worth a human follow-up, not a zero-FP claim.
    """
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    cands = _state_change_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no state-changing endpoints in surface",
                    "findings": 0}

    role = target_roles[0]
    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()

    for e in cands:
        if e.path_template in seen_templates:
            continue
        if len(seen_templates) >= 20:
            break
        seen_templates.add(e.path_template)
        url = e.examples[0]
        probed += 1
        try:
            resp = await role_manager.request_as(role, "GET", url, timeout=10.0)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            continue
        if 200 <= resp.status_code < 300 and len(resp.content or b"") >= 2:
            findings.append(
                _state_changing_get_finding(url, e.path_template, e.method.upper(), role)
            )

    return findings, {
        "ok": True, "probed": probed, "templates_tested": len(seen_templates),
        "findings": len(findings), "role": role,
    }
async def _stage_reset_no_verify(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """POST a chosen new password to the reset endpoint with NO token, then try to
    log in with it directly (Phase 2.1, ACTIVE write). Decisive: a real, working
    login is the proof — no guessing from the reset response alone.
    """
    reset_url = _detect_reset_url(endpoint_map)
    if not reset_url:
        return [], {"ok": True, "skipped": "no password-reset endpoint discovered", "findings": 0}

    prov_roles = [r for r in target_roles if r.startswith("prov_")]
    if not prov_roles:
        return [], {"ok": True,
                    "skipped": "no leo-provisioned ('prov_*') role available — "
                               "never tested against an operator-configured identity",
                    "findings": 0}

    canaries = role_manager.canaries()
    findings: list[Finding] = []
    tried = 0

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for role in prov_roles:
            markers = canaries.get(role, [])
            email = next((m for m in markers if "@" in m), None)
            username = next((m for m in markers if "@" not in m), None)
            if not email:
                continue
            try:
                cfg = role_manager.role_config(role)
            except AuthError:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if cfg.auth_type != AuthType.FORM_LOGIN or not cfg.login_url:
                continue  # can't independently verify login without a form-login role

            new_password = f"Reset-{uuid.uuid4().hex[:12]}!Aa1"
            reset_headers = {"Content-Type": "application/json", "Accept": "application/json"}
            confirmed = False
            for id_field in _RESET_IDENTIFIER_FIELDS:
                for pw_field in _RESET_NEW_PASSWORD_FIELDS:
                    tried += 1
                    try:
                        reset_resp = await client.post(
                            reset_url, json={id_field: email, pw_field: new_password},
                            headers=reset_headers,
                        )
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if not (200 <= reset_resp.status_code < 300):
                        continue
                    login_body = {
                        cfg.username_field: username or email,
                        cfg.password_field: new_password,
                    }
                    login_kwargs = (
                        {"json": login_body} if cfg.login_format == "json"
                        else {"data": login_body}
                    )
                    try:
                        login_resp = await client.post(cfg.login_url, headers=reset_headers,
                                                        **login_kwargs)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if 200 <= login_resp.status_code < 300:
                        findings.append(_reset_no_verify_finding(reset_url, role, id_field, pw_field))
                        confirmed = True
                        break
                if confirmed:
                    break

    return findings, {"ok": True, "reset_url": reset_url, "roles_tried": prov_roles,
                      "attempts": tried, "findings": len(findings)}
async def _stage_reset_poison(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map,
    oast_client: Optional[object], test_email: Optional[str],
) -> tuple[list, dict]:
    """Host-header password-reset poisoning → account takeover (ACTIVE; OAST-gated)."""
    if oast_client is None:
        return [], {"ok": True, "skipped": "no OAST collector configured", "findings": 0}
    reset_url = _detect_reset_url(endpoint_map)
    if not reset_url:
        return [], {"ok": True, "skipped": "no password-reset endpoint discovered", "findings": 0}
    if not test_email:
        return [], {"ok": True, "skipped": "no controlled test-account email", "findings": 0}
    cfg = ResetPoisonConfig(reset_url=reset_url, account_email=test_email)
    result = await ResetPoisonScanner(role_manager, oast_client, cfg).run(
        job.job_id, job.target
    )
    return list(result.findings), {
        "ok": True, "findings": len(result.findings), "reset_url": reset_url,
    }
