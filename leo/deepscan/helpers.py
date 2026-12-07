"""Deep-scan shared helpers.

Carved out of ``orchestrator.py`` (C5): endpoint-finders, id-harvesting / URL
synthesis, response oracles, WAF/liveness probes, role validation & provisioning,
and the persistence primitives (``_replace_results`` / ``_count_by_severity``).
Imports mirror the orchestrator header; nothing here imports the orchestrator or the
package facade, so there is no cycle. Pulled in via ``from .helpers import *``.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from ..auth import AuthType
from ..discovery.models import Endpoint, EndpointObservation
from ..jwtaudit.auditor import decode_jwt
from ..models import Finding, ScannerResult, ScannerStatus, Severity
from ..paramminer.miner import ParamMiner
from ..scanners import get_scanner
from ..schema_ingest.models import GraphQLOperation, ProducerConsumerLink
from ..wafdetect import WafFingerprint, detect_waf
from ..origin_osint import _registrable
from ..js_config_recon import _SCRIPT_SRC_RE
from ..admin_recon import _SPA_SHELL_RE

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ..config import Settings
    from ..auth import RoleManager
    from ..models import ScanJob

from .constants import *  # noqa: F401,F403
from .findings import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.helpers")

__all__ = [
    '_dbms_hint',
    '_detect_waf',
    '_nuclei_automatic',
    '_wide_probe_allowed',
    '_live_hosts',
    '_apex_banned',
    '_role_hostnames',
    '_validate_role_dns',
    '_validate_role_login',
    '_midscan_ban_warning',
    '_mine_param_surface',
    '_surface_urls',
    '_run_surface_scanner',
    '_replace_results',
    '_count_by_severity',
    '_register_candidate_urls',
    '_auto_provision',
    '_authed_recrawl',
    '_authed_jsrecon_delta',
    '_stage_authed_jsrecon',
    '_bearer_token_from_headers',
    '_render_template',
    '_harvest_ids_and_urls',
    '_object_templated_endpoints',
    '_seed_owned_object_urls',
    '_mask_id',
    '_detect_graphql_url',
    '_graphql_surface_from_job',
    '_discover_oauth_client_id',
    '_detect_profile_update_pair',
    '_detect_reset_url',
    '_detect_register_url',
    '_value_reflected',
    '_register_reflects_privilege',
    '_path_segments',
    '_is_auth_or_onboarding_path',
    '_infra_exposure_coverage',
    '_distinctive_markers',
    '_fanout_host_timeout',
    '_numeric_id_endpoints',
    '_swap_id',
    '_body_sig',
    '_numeric_query_id_endpoints',
    '_swap_query_id',
    '_id_taking_write_endpoints',
    '_victim_id_candidates',
    '_admin_privileged_get_endpoints',
    '_is_admin_content',
    '_credential_mint_endpoints',
    '_webhook_provider_name',
    '_webhook_structured_payload',
    '_webhook_sig_header',
    '_is_webhook_processed',
    '_webhook_targets',
    '_prod_host',
    '_collection_post_endpoints',
    '_interesting_bucket_keys',
    '_scan_open_bucket_files',
    '_upload_field_names',
    '_upload_payloads',
    '_walk_strings',
    '_upload_candidate_urls',
    '_is_plaintext_password_value',
    '_is_credential_scannable',
    '_seat_chain_role',
    '_extract_api_paths_from_sourcemap',
    '_fetch_home_and_js',
    '_privileged_register_candidates',
    '_upload_endpoints',
    '_extract_upload_url',
    '_orm_error_writable_endpoints',
    '_state_change_endpoints',
]


async def _detect_waf(base_url: str) -> WafFingerprint:
    """WAF probe wrapper — module-level so tests can stub it; never raises.

    Behind a tarpitting WAF the full Nuclei template flood is wasted; the returned
    fingerprint drives the surface pass into a targeted, low-rate mode instead.
    """
    try:
        return await detect_waf(base_url)
    except Exception:  # defensive: a WAF probe failure must never abort the chain
        logger.exception("deep_scan: WAF probe failed for %s", base_url)
        return WafFingerprint()
def _nuclei_automatic(settings: "Settings", waf: "Optional[object]" = None) -> bool:
    """Whether the passive Nuclei path should use -as tech-based template selection.

    BREADTH uncork: on a target with NO WAF, run the FULL corpus (return False) — the
    tech-scoped -as slice misses everything outside the detected stack. Behind a WAF
    keep -as (return True), since a full flood only tarpits. Gated by
    ``nuclei_full_corpus_no_waf``; ``waf=None`` (verdict unknown) stays conservative.
    """
    if not bool(getattr(settings, "nuclei_automatic_scan", True)):
        return False  # operator forced the exhaustive sweep everywhere
    waf_present = bool(getattr(waf, "present", False)) if waf is not None else True
    if not waf_present and bool(getattr(settings, "nuclei_full_corpus_no_waf", True)):
        return False  # no WAF + uncork on → full corpus, not the -as slice
    return True
def _wide_probe_allowed(waf: "Optional[object]", settings: "Optional[object]" = None) -> bool:
    """Safety rail for BREADTH-heavy active probes (full-range ports, vhost fuzz, big
    ffuf, level-5 sqlmap, git-dump).

    Returns True only where a loud sweep won't self-ban: no WAF present. On a WAF-fronted
    apex these belong on a resolved origin-IP / dev vantage instead (the caller aims them
    there). Conservative when the WAF verdict is unknown (``waf=None`` → False).
    """
    if waf is None:
        return False
    return not bool(getattr(waf, "present", False))
async def _live_hosts(
    hosts: list[str], scheme: str, *, timeout: float = 12.0,
    concurrency: int = 20, retries: int = 1,
) -> list[str]:
    """Filter ``hosts`` to those that answer one cheap HTTP request (any status).

    subfinder/katana yield many dead names; without this the host-fanout pays a full
    crawl + Nuclei timeout on each dead host. A single bounded GET per host gates them
    out. A 401/403/404/5xx all count as *alive* (the service is there, just guarded)
    and input order is kept.

    WAF-aware, because "no live hosts" was blinding whole scans on tarpitting WAFs
    (Qrator/Cloudflare/NGENIX) — those don't refuse the connection, they *stall* it,
    so a short-timeout probe reads a live-but-guarded host as dead. So a **timeout**
    (tarpit) is retried once with a doubled budget before the host is dropped, while a
    connection refusal / DNS failure / TLS error drops it immediately (genuinely
    unreachable — no retry, keeps the dead-host path fast). Proxy rotation / UA
    randomization is applied when the operator configured evasion, so probes can
    survive an IP ban.
    """
    if not hosts:
        return []
    from .. import evasion as _evasion

    sem = asyncio.Semaphore(concurrency)
    live: set[str] = set()

    async def _probe(host: str) -> None:
        url = f"{scheme}://{host}/"
        attempt_timeout = timeout
        for _attempt in range(retries + 1):
            kwargs = _evasion.patch_client_kwargs({
                "follow_redirects": False, "timeout": attempt_timeout,
                "verify": False,  # noqa: S501 — liveness probe
            })
            headers = _evasion.get_headers()  # random UA if evasion is active
            headers.setdefault("User-Agent", _LIVENESS_UA)  # else a plain browser UA
            try:
                async with sem, httpx.AsyncClient(**kwargs) as client:
                    await client.get(url, headers=headers)
                live.add(host)
                return
            except httpx.TimeoutException:
                attempt_timeout *= 2  # tarpit: give the guarded host a longer budget
                continue
            except Exception:  # dead: DNS fail / refused / TLS error — don't retry
                return

    await asyncio.gather(*(_probe(h) for h in hosts))
    return [h for h in hosts if h in live]
async def _apex_banned(target: str) -> bool:
    """True if the apex now TIMES OUT or 429s our probe — a mid-scan IP ban / hard throttle.

    Distinguishes a ban (timeout / 429) from a normal reachable host (any other status,
    incl. a 403 WAF *challenge*) and from a genuinely-down host (connection refused / DNS).
    Evasion-aware; never raises.
    """
    from .. import evasion as _evasion

    kwargs = _evasion.patch_client_kwargs({
        "follow_redirects": False, "timeout": 8.0, "verify": False,  # noqa: S501
    })
    headers = _evasion.get_headers()
    headers.setdefault("User-Agent", _LIVENESS_UA)
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            resp = await client.get(target, headers=headers)
        return resp.status_code == 429
    except httpx.TimeoutException:
        return True
    except Exception:  # refused / DNS / TLS — not a ban signal
        return False
def _role_hostnames(cfg) -> set[str]:
    """Hostnames a role's auth flow will contact (login / CSRF / refresh URLs)."""
    hosts: set[str] = set()
    for url in (
        getattr(cfg, "login_url", None),
        getattr(cfg, "csrf_url", None),
        getattr(cfg, "refresh_url", None),
        getattr(cfg, "identity_url", None),
    ):
        if url:
            h = urlparse(url).hostname
            if h:
                hosts.add(h)
    return hosts
async def _validate_role_dns(
    role_manager: "RoleManager", roles: list[str]
) -> tuple[list[str], dict[str, str]]:
    """Split ``roles`` into (resolvable, {broken: reason}) by DNS-checking their hosts.

    A role pointing at an unresolvable login/CSRF host (a typo in the config) crashes
    its stage mid-run with a DNS error that is indistinguishable from a WAF block — so
    catch it up front, drop the role, and report it as a config bug, not a clean miss.
    Cookie/session roles carry no URLs (empty host set) and pass through untouched.
    """
    import socket

    good: list[str] = []
    broken: dict[str, str] = {}
    loop = asyncio.get_event_loop()
    for role in roles:
        try:
            cfg = role_manager.role_config(role)
        except Exception:
            good.append(role)  # no config to validate (e.g. imported session)
            continue
        bad_host = None
        for host in _role_hostnames(cfg):
            try:
                await loop.run_in_executor(None, socket.getaddrinfo, host, None)
            except OSError:
                bad_host = host
                break
        if bad_host:
            broken[role] = f"unresolvable host '{bad_host}'"
        else:
            good.append(role)
    return good, broken
async def _validate_role_login(
    role_manager: "RoleManager", roles: list[str], target: str | None = None
) -> tuple[list[str], dict[str, str]]:
    """Acquire sessions and use only configured identity endpoints as proof.

    The target root is intentionally not probed here: login pages and SPA shells
    commonly return the same 200 for anonymous and authenticated users. Without a
    configured read-only identity oracle, the session remains usable but unverified.
    """
    good: list[str] = []
    failed: dict[str, str] = {}

    for role in roles:
        cached_before_refresh = (role_manager.peek_session(role)
                                 if hasattr(role_manager, "peek_session") else None)
        was_expired = bool(cached_before_refresh and cached_before_refresh.is_expired())
        try:
            session = await role_manager.get_session(role)
            if session.as_scan_auth().is_empty():
                failed[role] = "login returned empty session (no cookies or token)"
                continue
        except Exception as exc:
            if was_expired and hasattr(role_manager, "mark_verification"):
                role_manager.mark_verification(role, "expired", "refresh_failed")
            failed[role] = ("session expired and refresh failed" if was_expired
                            else f"login failed: {exc}")
            continue

        if target and hasattr(role_manager, "verify_identity"):
            identity = await role_manager.verify_identity(role)
            state = identity.get("status", "unknown")
            if state in {"rejected", "expired"}:
                failed[role] = f"identity session {state}; behind-login surface remains UNTESTED"
                continue

        good.append(role)
    return good, failed
def _midscan_ban_warning(stages: dict) -> Optional[str]:
    """Warn when a cluster of internal-client stages went unreachable (likely IP ban)."""
    hit: list[str] = []
    for name, st in stages.items():
        if not isinstance(st, dict):
            continue
        blob = f"{st.get('skipped', '')} {st.get('error', '')}".lower()
        for rc in st.get("per_role", []) or []:
            blob += " " + str(rc.get("error", "")).lower()
        if any(m in blob for m in _BAN_MARKERS):
            hit.append(name)
    if len(hit) >= 2:
        return (
            "scanner IP likely WAF-banned mid-scan — "
            f"{len(hit)} stage(s) went unreachable ({', '.join(sorted(hit))}); "
            "internal-client coverage on the apex is unreliable. Re-run later, via a "
            "different egress IP, or import_session for the behind-login surface."
        )
    return None
async def _mine_param_surface(
    endpoint_map,
    *,
    max_urls: int = _PARAMMINE_MAX_URLS,
    per_url: int = _PARAMMINE_MAX_PER_URL,
    budget_s: int = _PARAMMINE_BUDGET_S,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Discover hidden GET parameters on a bounded set of base paths.

    Hidden params are the surface every injection detector scales with: a server
    that silently honours ``?debug=`` / ``?url=`` / ``?file=`` exposes SQLi / SSRF /
    LFI sinks the crawler never linked to. Returns ``(augmented_param_urls,
    ssrf_candidates)`` — the first feeds sqlmap/Dalfox (URLs carrying the new params),
    the second feeds the SSRF→metadata probe as ``(url, param)`` pairs. All read-only
    GET; bounded by a shared wall-clock deadline so the pass can never run away.
    """
    base_urls: list[str] = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        base = e.examples[0].split("#")[0].split("?")[0]
        if base in seen:
            continue
        seen.add(base)
        base_urls.append(base)
        if len(base_urls) >= max_urls:
            break
    if not base_urls:
        return [], []

    deadline = time.monotonic() + budget_s
    miner = ParamMiner()
    augmented: list[str] = []
    candidates: list[tuple[str, str]] = []
    try:
        for base in base_urls:
            if time.monotonic() >= deadline:
                break
            try:
                params = (await miner.mine(base, deadline=deadline))[:per_url]
            except Exception:  # defensive: one bad URL must not abort the pass
                logger.debug("deep_scan: param mining failed for %s", base, exc_info=True)
                continue
            if not params:
                continue
            query = "&".join(f"{p}=1" for p in params)
            sep = "&" if "?" in base else "?"
            augmented.append(f"{base}{sep}{query}")
            candidates.extend((base, p) for p in params)
    finally:
        await miner.close()
    return augmented, candidates
def _surface_urls(endpoint_map) -> tuple[list[str], list[str]]:
    """Return ``(all_get_urls, parameterized_urls)`` from a combined surface.

    The full list drives template scanning (CVEs / exposed panels / misconfig fire
    on *every* discovered path, not just the homepage); the parameterized subset
    drives active value fuzzing (SQLi / XSS / SSTI on params).
    """
    all_urls: list[str] = []
    param_urls: list[str] = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        if url in seen:
            continue
        seen.add(url)
        all_urls.append(url)
        if e.params or "?" in url:
            param_urls.append(url)
    return all_urls[:_MAX_SURFACE_URLS], param_urls[:_MAX_SURFACE_URLS]
async def _run_surface_scanner(
    name: str,
    *,
    base_url: str,
    urls: list[str],
    work_dir: Path,
    timeout: int,
    label: str,
    **options,
) -> tuple[list[Finding], dict]:
    """Run an installed scanner over a list of ``urls`` (via a targets file).

    Returns ``(findings, stage)``. Missing/unimplemented binaries are reported as a
    skip, not an error, so a host without (say) dalfox still gets the nuclei pass.
    """
    try:
        scanner = get_scanner(name)
    except KeyError as exc:
        return [], {"ok": False, "error": str(exc)}
    if not scanner.is_installed() or not scanner.implemented:
        return [], {"ok": True, "skipped": f"{name} not installed", "findings": 0}
    if not urls:
        return [], {"ok": True, "skipped": "no surface urls", "findings": 0}

    work_dir.mkdir(parents=True, exist_ok=True)
    targets_file = work_dir / f"deep_{label}_targets.txt"
    targets_file.write_text("\n".join(urls), encoding="utf-8")
    try:
        result = await scanner.run(
            target=base_url, work_dir=work_dir, timeout=timeout,
            targets_file=str(targets_file), **options,
        )
    except Exception as exc:  # defensive: a scanner crash must not abort the chain
        logger.exception("deep_scan surface scanner %s failed", label)
        return [], {"ok": False, "error": str(exc)}
    return list(result.findings), {
        "ok": result.status != ScannerStatus.FAILED,
        "findings": len(result.findings),
        "urls": len(urls),
        "error": result.error,
    }
def _replace_results(job: "ScanJob", scanner: str, result: ScannerResult) -> None:
    """Drop any prior ScannerResult from ``scanner`` and append the new one.

    Keeps ``deep_scan`` idempotent: running it twice on a job doesn't double-count
    the deep findings in ``job.all_findings()``.
    """
    job.results = [r for r in job.results if r.scanner != scanner]
    job.results.append(result)
def _count_by_severity(findings: list) -> dict[str, int]:
    """Tally findings by severity value (``critical``/``high``/...)."""
    counts: dict[str, int] = {}
    for f in findings:
        sev = getattr(f, "severity", None)
        key = sev.value if isinstance(sev, Severity) else str(sev or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts
def _register_candidate_urls(endpoint_map) -> list[str]:
    """Every register-ish POST endpoint the crawl/JS-recon surfaced, strongest signal
    first — fed to the provisioner so it targets real endpoints before blind guesses.
    """
    if endpoint_map is None:
        return []
    urls: list[str] = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if not e.examples or e.method.upper() != "POST":
            continue
        segs = _path_segments(e.path_template)
        if "password" in segs or any(h in segs for h in _RESET_HINTS):
            continue
        if any(s in _REGISTER_SEGMENTS for s in segs):
            u = e.examples[0]
            if u not in seen:
                seen.add(u)
                urls.append(u)
    return urls
async def _auto_provision(
    provisioner: Optional[object],
    role_manager: "RoleManager",
    job: "ScanJob",
    deep_findings: list,
    endpoint_map=None,
    mailsink: Optional[object] = None,
    mailsink_mail_domain: str = "",
) -> dict:
    """Mint two throwaway identities via the target's PUBLIC signup.

    Registers ``prov_a``/``prov_b`` as roles (read-only registration) so the
    authenticated detectors can run cross-account with no operator-issued
    credentials — the unlock for BOLA/IDOR/BFLA on a hardened target. Any active
    mass-assign privesc finding (staging-gated) is stored on the job. Never raises:
    provisioning failure must not abort the chain.

    The provisioner discovers the signup endpoint autonomously (surface-found
    register POSTs first, then a common-path probe list, then field/encoding shape
    variants) — no ``provision:`` config or server-side <form> required.
    """
    # Lazy import keeps the provisioner package off deepscan's import path.
    from ..provisioner import ProvisionConfig, Provisioner

    if provisioner is not None:
        prov = provisioner
    else:
        cfg = ProvisionConfig()
        if mailsink is not None and mailsink_mail_domain:
            # Route throwaway emails to the sink's catch-all so verification mail
            # actually lands where we can read it.
            cfg.mailsink_mail_domain = mailsink_mail_domain
        prov = Provisioner(role_manager, cfg, mailsink=mailsink)
    candidate_urls = _register_candidate_urls(endpoint_map)
    try:
        report = await prov.run(job.job_id, job.target, candidate_urls=candidate_urls)
    except Exception as exc:  # defensive: provisioning must never abort the chain
        logger.exception("deep_scan: auto-provisioning failed for %s", job.job_id)
        return {"attempted": True, "error": str(exc)}

    # CAPTCHA UI-gate bypass: the signup page embeds a widget, but we created a live
    # account via the direct API without solving it. Proof-by-write is already satisfied
    # (the provisioner only reports accounts it actually logged in), so this is a
    # confirmed CRITICAL — emit it alongside any mass-assign finding.
    if report.captcha_bypass:
        report.findings.append(_captcha_bypass_finding(job.target, report.captcha_bypass))

    # Email-verification gate bypass: registered, read the target's own verification
    # mail from the sink, clicked the link, logged in. Proof-by-write satisfied (the
    # provisioner only reports it on a working session) → confirmed CRITICAL.
    if report.email_verify_bypass:
        report.findings.append(
            _email_verify_bypass_finding(job.target, report.email_verify_bypass)
        )

    if report.findings:  # active mass-assign → privesc (staging-gated) + captcha bypass
        _replace_results(
            job, "provisioner",
            ScannerResult(
                scanner="provisioner", category="access-control",
                status=ScannerStatus.DONE, findings=report.findings,
                summary=f"{len(report.findings)} provisioning finding(s)",
            ),
        )
        deep_findings.extend(report.findings)

    accounts = [a.role_name for a in report.accounts]
    logger.info(
        "deep_scan: auto-provision for %s -> %s (%s)",
        job.job_id, accounts or "no accounts", report.skipped_reason or "ok",
    )
    return {
        "attempted": True,
        "accounts": accounts,
        "skipped_reason": report.skipped_reason,
        "captcha_bypass": report.captcha_bypass,
        "captcha_provider": (report.stats or {}).get("captcha_provider"),
        "email_verify_bypass": report.email_verify_bypass,
    }
def _want_authed_recrawl_headless(
    role: str, role_auth_type, settings: "Settings"
) -> bool:
    """Decide whether the authenticated re-crawl should render the DOM (headless).

    Pure (no network, no I/O) so the policy is unit-testable. Headless ON when ANY of:
      * the global override ``authed_recrawl_headless`` is set (all roles);
      * the role is an imported browser SESSION (SPA/JS/SMS-OTP logins whose surface is
        client-rendered XHR) and the sessions knob is on;
      * the role is an AUTO-PROVISIONED account (``prov_*``) and the provisioned knob is
        on — these register as BEARER/FORM_LOGIN (not SESSION), so the sessions gate
        misses them even though auto-provision is the primary behind-login path.
    The caller always falls back to a plain crawl when headless yields nothing, so a
    True here never does worse than a plain crawl.
    """
    if bool(getattr(settings, "authed_recrawl_headless", False)):
        return True
    if role_auth_type is AuthType.SESSION and bool(
        getattr(settings, "authed_recrawl_headless_for_sessions", True)
    ):
        return True
    if str(role).startswith("prov_") and bool(
        getattr(settings, "authed_recrawl_headless_for_provisioned", True)
    ):
        return True
    return False


async def _authed_recrawl(
    role_manager: "RoleManager",
    job: "ScanJob",
    role: str,
    work_dir: Path,
    timeout: int,
    settings: "Settings",
) -> dict:
    """Re-crawl the target authenticated as ``role`` and fold the surface into the job.

    The endpoint map built before this point is the *anonymous* surface: it only
    contains what a logged-out visitor reaches. The endpoints that carry the
    business-logic objects — ``/api/me``, ``/api/orders/{id}``, a student's dashboard
    XHRs — are emitted by the SPA only once authenticated, so the authz detectors
    (BOLA / access-control / IDOR) never see them. That is the root cause of the
    "clean perimeter, nothing behind the login" failure mode.

    This runs katana a second time carrying ``role``'s live session cookies/headers
    and appends the result to the job under a distinct scanner name (so re-running
    deep_scan stays idempotent and the original anonymous ``katana`` result is kept).
    ``combined_endpoint_map`` merges every katana finding by its ``endpoints_detail``,
    so the caller just rebuilds the map afterwards to pick the authed routes up.

    Read-only crawl. Never raises — any failure (missing binary, login failure,
    timeout) is recorded and leaves the anonymous surface untouched.
    """
    try:
        session = await role_manager.get_session(role)
    except Exception as exc:  # auth/login failure must not abort the deep pass
        logger.exception("deep_scan: authed re-crawl login failed for role %s", role)
        previous = role_manager.peek_session(role) if hasattr(role_manager, "peek_session") else None
        session_state = "expired" if previous and previous.is_expired() else "unknown"
        return {"ok": False, "error": f"login failed: {exc}", "endpoints": 0,
                "crawl_success": False, "crawl_status": "failed",
                "session_verification": {"status": session_state, "identity": {}}}

    auth = session.as_scan_auth()
    has_browser_auth = bool(session.local_storage or session.session_storage
                             or session.browser_cookies or session.browser_session_ref)
    if auth.is_empty() and not has_browser_auth:
        # A session with no cookies/headers re-crawls identically to anonymous —
        # nothing to gain, and it would just double the crawl cost.
        return {"ok": False, "skipped": "session carries no HTTP or browser auth state",
                "endpoints": 0, "crawl_success": False, "crawl_status": "skipped",
                "session_verification": role_manager.verification_of(role)}

    # Decide whether to render the DOM. An imported browser SESSION is used precisely
    # for SPA / JS / SMS-OTP logins whose authenticated surface is XHR the SPA emits
    # only after client-side rendering, so default headless ON for those (overridable).
    try:
        role_auth_type = role_manager.role_config(role).auth_type
    except Exception:
        role_auth_type = None
    want_headless = _want_authed_recrawl_headless(role, role_auth_type, settings)

    # Browser-only session state (notably localStorage bearer tokens) cannot be
    # represented by Katana's HTTP headers. Reuse the existing managed Playwright
    # recon path and seed its isolated context from the origin-bound session record.
    browser_attempt = None
    if want_headless and (has_browser_auth or not auth.is_empty()):
        try:
            from ..server.tools.headless import headless_crawl
            anonymous_keys = {
                (str(detail.get("method") or "UNKNOWN").upper(),
                 str(detail.get("resolved_url") or detail.get("example") or detail.get("url") or ""))
                for scanner_result in (job.results or [])
                if not str(getattr(scanner_result, "scanner", "")).startswith("deep:katana_authed:")
                for finding in (getattr(scanner_result, "findings", []) or [])
                for detail in ((getattr(finding, "raw", {}) or {}).get("endpoints_detail", []) or [])
                if isinstance(detail, dict)
            }
            result = await headless_crawl(
                job.target, max_pages=100, timeout=timeout, job_id=job.job_id,
                session_role=role,
            )
            crawl_state = result.get("crawl_status", "failed")
            urls = result.get("endpoints_discovered", [])
            xhr_requests = result.get("xhr_requests", []) or []
            observed_keys = {
                (str(row.get("method") or "UNKNOWN").upper(), str(row.get("url") or ""))
                for row in xhr_requests if row.get("url")
            }
            xhr_urls = {url for _method, url in observed_keys}
            observed_keys.update(("GET", str(url)) for url in urls if str(url) not in xhr_urls)
            delta = len(observed_keys - anonymous_keys)
            browser_attempt = {
                "ok": bool(result.get("ok")), "role": role,
                "endpoints": len(urls), "authenticated_delta": delta,
                "crawl_success": crawl_state == "completed",
                "crawl_status": crawl_state,
                "session_verification": role_manager.verification_of(role),
                "budget_exhausted": crawl_state == "partial",
                "budget_stop_reason": (result.get("crawl_coverage") or {}).get("stop_reason"),
                "headless": True, "browser_session_ref": session.browser_session_ref,
            }
            if browser_attempt["ok"] and browser_attempt["crawl_success"]:
                return browser_attempt
        except Exception as exc:
            logger.exception("deep_scan: browser-session crawl failed for role %s", role)
            browser_attempt = {
                "ok": False, "role": role, "endpoints": 0,
                "authenticated_delta": 0, "crawl_success": False,
                "crawl_status": "failed", "session_verification":
                    role_manager.verification_of(role), "budget_exhausted": False,
                "error": f"browser-session crawl failed: {type(exc).__name__}",
            }

    # A browser-only session cannot be represented by Katana's HTTP headers.
    # Keep the browser failure visible instead of retrying anonymously.
    if auth.is_empty() and browser_attempt is not None:
        return browser_attempt
    try:
        scanner = get_scanner("katana")
    except KeyError as exc:
        return browser_attempt or {"ok": False, "error": str(exc), "endpoints": 0,
                                   "crawl_success": False, "crawl_status": "failed"}
    if not scanner.is_installed() or not getattr(scanner, "implemented", True):
        return browser_attempt or {"ok": False, "skipped": "katana not installed", "endpoints": 0,
                                   "crawl_success": False, "crawl_status": "skipped"}

    async def _crawl(headless: bool):
        return await scanner.run(
            target=job.target,
            work_dir=work_dir,
            timeout=timeout,
            auth_headers=auth.headers,
            auth_cookies=auth.cookies,
            headless=headless,
        )

    def _count(res) -> int:
        n = 0
        for f in res.findings:
            detail = (getattr(f, "raw", None) or {}).get("endpoints_detail")
            if detail:
                n = max(n, len(detail))
        return n

    def _surface_keys(results) -> set[tuple[str, str]]:
        keys: set[tuple[str, str]] = set()
        for scanner_result in results or []:
            if str(getattr(scanner_result, "scanner", "")).startswith("deep:katana_authed:"):
                continue
            for finding in getattr(scanner_result, "findings", []) or []:
                for detail in (getattr(finding, "raw", {}) or {}).get("endpoints_detail", []) or []:
                    if not isinstance(detail, dict):
                        continue
                    location = (detail.get("resolved_url") or detail.get("example")
                                or detail.get("url") or detail.get("template") or "")
                    if location:
                        keys.add((str(detail.get("method") or "UNKNOWN").upper(), str(location)))
        return keys

    anonymous_surface_before = _surface_keys(job.results)

    try:
        result = await _crawl(want_headless)
    except Exception as exc:  # defensive: a crawler crash must not abort the chain
        logger.exception("deep_scan: authed re-crawl failed for role %s", role)
        return {"ok": False, "error": str(exc), "endpoints": 0,
                "crawl_success": False, "crawl_status": "failed",
                "session_verification": role_manager.verification_of(role)}

    n_endpoints = _count(result)
    resulting_surface = _surface_keys([result])
    authenticated_delta = len(resulting_surface - anonymous_surface_before)
    used_headless = want_headless
    # Never do worse than a plain crawl: if headless yielded nothing (no Chromium,
    # render failure), retry without it and keep whichever recovered more surface.
    if want_headless and (result.status == ScannerStatus.FAILED or n_endpoints == 0):
        try:
            plain = await _crawl(False)
            if plain.status != ScannerStatus.FAILED and _count(plain) >= n_endpoints:
                result, n_endpoints, used_headless = plain, _count(plain), False
        except Exception:
            logger.exception("deep_scan: authed re-crawl plain fallback failed for %s", role)
    # Persist under a PER-ROLE name so re-crawls at different privilege levels do not
    # overwrite each other (the merge keys on finding.scanner=="katana", not on this
    # wrapper name, so every tier's surface is still folded into combined_endpoint_map).
    result_name = f"deep:katana_authed:{role}"
    if result.findings:
        _replace_results(
            job, result_name,
            ScannerResult(
                scanner=result_name, category="discovery",
                status=ScannerStatus.DONE, findings=result.findings,
                summary=f"authenticated re-crawl as '{role}' recovered "
                        f"{n_endpoints} endpoint(s)",
            ),
        )
    return {
        "ok": result.status != ScannerStatus.FAILED,
        "role": role,
        "endpoints": n_endpoints,
        "authenticated_delta": authenticated_delta,
        "crawl_success": result.status != ScannerStatus.FAILED,
        "crawl_status": "completed" if result.status != ScannerStatus.FAILED else "failed",
        "session_verification": role_manager.verification_of(role),
        "budget_exhausted": result.status == ScannerStatus.TIMEOUT,
        "budget_stop_reason": "crawler_timeout"
            if result.status == ScannerStatus.TIMEOUT else None,
        "headless": used_headless,
        "status": result.status.value,
        "browser_attempt": browser_attempt,
    }
def _bearer_token_from_headers(headers: dict) -> Optional[str]:
    """Pull a raw bearer/JWT out of an Authorization header (any case).

    Imported SESSION roles keep the token in ``Authorization`` (``Session.token`` stays
    ``None``), and an API like VAmPI sends the JWT with no ``Bearer `` prefix — so strip
    an optional prefix and hand the rest to decode_jwt.
    """
    for key, value in (headers or {}).items():
        if key.lower() == "authorization" and value:
            tok = value.strip()
            if tok.lower().startswith("bearer "):
                tok = tok[7:].strip()
            return tok or None
    return None
def _render_template(template: str, value: str) -> str:
    """Fill the first ``{...}`` placeholder in a path template with ``value``."""
    return re.sub(r"\{[^}]+\}", value, template, count=1)
def _harvest_ids_and_urls(body, _depth: int = 0) -> tuple[set[str], set[str]]:
    """Recursively pull id-valued fields and same-origin URL paths out of JSON.

    Returns ``(id_values, url_paths)`` — id values feed path substitution, url paths
    (``_url``/``href``-typed fields, or any value that is an absolute path) are seeded
    directly as owned-object endpoints.
    """
    ids: set[str] = set()
    urls: set[str] = set()
    if _depth > 6:
        return ids, urls
    if isinstance(body, dict):
        for k, v in body.items():
            kl = str(k).lower()
            if isinstance(v, (str, int)) and (kl in _ID_KEYS or kl.endswith("_id")):
                ids.add(str(v).strip())
            if isinstance(v, str) and (
                kl.endswith("_url") or kl in ("url", "href", "link") or v.startswith("/")
            ):
                path = urlparse(v).path if "://" in v else v
                if path.startswith("/") and " " not in path:
                    urls.add(path)
            if isinstance(v, (dict, list)):
                sub_i, sub_u = _harvest_ids_and_urls(v, _depth + 1)
                ids |= sub_i
                urls |= sub_u
    elif isinstance(body, list):
        for item in body[:25]:
            sub_i, sub_u = _harvest_ids_and_urls(item, _depth + 1)
            ids |= sub_i
            urls |= sub_u
    return ids, urls
def _object_templated_endpoints(endpoint_map) -> list:
    """GET endpoints with exactly one ``{param}`` that plausibly address an object."""
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or e.path_template.count("{") != 1:
            continue
        tl = e.path_template.lower()
        param = re.search(r"\{([^}]+)\}", e.path_template)
        pname = (param.group(1).lower() if param else "")
        if any(h in tl for h in _OBJECT_PATH_HINTS) or any(
            h in pname for h in _OBJECT_PARAM_HINTS
        ):
            out.append(e)
    return out
async def _seed_owned_object_urls(
    role_manager: "RoleManager",
    roles: list[str],
    endpoint_map,
    timeout: int,
    client: Optional[httpx.AsyncClient] = None,
    raw_ids_out: Optional[dict[str, list[str]]] = None,
) -> tuple[list[Endpoint], dict]:
    """Seed each identity's real owned-object URLs into ``endpoint_map`` (BUG-1).

    Returns ``(new_endpoints, stats)``. The caller merges the endpoints into the
    surface *before* access_control / bola / idor_sweep so they probe the real peer
    object (``/users/v1/<userB>``) instead of the dead placeholder (``/users/v1/1``).
    Read-only GETs; never raises (a failure leaves the surface untouched).

    ``raw_ids_out``, if given, is updated in-place with ``{role: [own ids...]}`` —
    the UNMASKED identity ids this function already resolves (JWT claims + profile
    harvest + canary), so a later stage (credential_minting_idor, Phase 1.4) can
    reuse them for a genuine cross-user test instead of re-resolving identity itself.
    """
    base = endpoint_map.base_url.rstrip("/")
    canaries = role_manager.canaries()
    templated = _object_templated_endpoints(endpoint_map)
    from ..discovery.models import endpoint_key, merge_endpoint

    existing = {endpoint_key(e, endpoint_map.base_url) for e in endpoint_map.endpoints}
    seeded: dict[tuple[str, str, int | None, str, str], Endpoint] = {}
    per_role_ids: dict[str, list[str]] = {}
    profile_hits: set[str] = set()

    def _seed_path(path: str, role: str, origin_base: str | None = None) -> None:
        origin_base = (origin_base or base).rstrip("/")
        absolute = path.startswith(("http://", "https://"))
        if absolute:
            source_origin = urlparse(path)
            allowed_origin = urlparse(origin_base)
            try:
                source_port = source_origin.port or {"http": 80, "https": 443}.get(source_origin.scheme.lower())
                allowed_port = allowed_origin.port or {"http": 80, "https": 443}.get(allowed_origin.scheme.lower())
            except ValueError:
                logger.debug("suppressed exception", exc_info=True)
                return
            if (source_origin.scheme.lower(), (source_origin.hostname or "").lower(), source_port) != (
                allowed_origin.scheme.lower(), (allowed_origin.hostname or "").lower(), allowed_port,
            ):
                # Profile data cannot extend the authorized origin set.
                return
            route_path = source_origin.path
            resolved = path
        else:
            route_path = path
            resolved = origin_base + path
        candidate = Endpoint(
            method="GET", path_template=route_path, examples=[resolved],
            source="object_url_seed", observations=[EndpointObservation(
                source="object_url_seed", route_type="static", method="GET",
                original_url=path, resolved_url=resolved,
                evidence_ref=f"owned-object-url-seed:{role}:{path}",
                role_context={"role": role},
            )],
        )
        key = endpoint_key(candidate, endpoint_map.base_url)
        if key not in existing and key not in seeded and len(seeded) >= _MAX_SEEDED_OBJECT_URLS:
            return
        if key in seeded:
            seeded[key] = merge_endpoint(seeded[key], candidate, base_url=endpoint_map.base_url)
        else:
            seeded[key] = candidate
        existing.add(key)

    own_client = client is None
    client = client or httpx.AsyncClient(
        follow_redirects=False, timeout=min(timeout, 8.0), verify=False  # noqa: S501
    )
    try:
        for role in roles:
            try:
                session = await role_manager.get_session(role)
                auth = session.as_scan_auth()  # works for real + imported sessions
            except Exception:  # auth failure for one role must not abort seeding
                continue
            ids: set[str] = set()
            # (a) identity from the session's JWT claims (token lives in headers)
            tok = _bearer_token_from_headers(auth.headers)
            if tok:
                dec = decode_jwt(tok)
                if dec:
                    for ck, cv in (dec.get("payload") or {}).items():
                        if ck.lower() in _ID_CLAIMS and isinstance(cv, (str, int)):
                            ids.add(str(cv).strip())
            # (b) identity + owned-object URLs from the profile/me endpoint
            req_headers = dict(auth.headers)
            if auth.cookies:
                req_headers["Cookie"] = "; ".join(
                    f"{k}={v}" for k, v in auth.cookies.items()
                )
            for path in _PROFILE_PROBE_PATHS:
                try:
                    r = await client.get(base + path, headers=req_headers)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if r.status_code != 200:
                    continue
                try:
                    body = r.json()
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                profile_hits.add(path)
                hv, hu = _harvest_ids_and_urls(body)
                ids |= hv
                for rel in hu:
                    _seed_path(rel, role)
            # (c) the role's registered canary is also an owned marker
            path_ids = {v for v in ids if _PATH_ID_RE.match(v)}
            per_role_ids[role] = sorted(path_ids | set(canaries.get(role, [])))
            # substitute the real ids into every object-templated endpoint
            for e in templated:
                origin_base = base
                if e.examples:
                    parsed_example = urlparse(e.examples[0])
                    if parsed_example.scheme and parsed_example.netloc:
                        origin_base = f"{parsed_example.scheme}://{parsed_example.netloc}"
                for v in path_ids:
                    _seed_path(_render_template(e.path_template, v), role, origin_base)
    finally:
        if own_client:
            await client.aclose()

    if raw_ids_out is not None:
        raw_ids_out.update(per_role_ids)

    return list(seeded[key] for key in sorted(seeded)), {
        "ok": True,
        "roles": list(roles),
        "profile_hits": sorted(profile_hits),
        "identities": {r: [_mask_id(x) for x in v] for r, v in per_role_ids.items()},
        "seeded": len(seeded),
    }
def _mask_id(value: str) -> str:
    """Mask a possibly-sensitive id/email for the stage report."""
    if "@" in value:
        user, _, dom = value.partition("@")
        return (user[:2] + "***@" + dom) if user else value
    return value if len(value) <= 6 else value[:3] + "***" + value[-2:]
def _detect_graphql_url(endpoint_map) -> Optional[str]:
    """Return the first discovered URL whose path looks like a GraphQL endpoint."""
    for e in endpoint_map.endpoints:
        if e.examples and "graphql" in e.path_template.lower():
            return e.examples[0]
    return None
def _graphql_surface_from_job(job: "ScanJob"):
    """Reconstruct GraphQL operations + producer→consumer links from schema_ingest findings.

    Mirrors ``server._graphql_surface`` so the deep chain can drive the GraphQL BOLA
    agent off an already-ingested schema with no extra wiring.
    """
    ops: list = []
    links: list = []
    for result in job.results:
        for finding in result.findings:
            if finding.scanner != "schema_ingest":
                continue
            for o in finding.raw.get("graphql_operations", []) or []:
                ops.append(GraphQLOperation.model_validate(o))
            for link in finding.raw.get("links", []) or []:
                links.append(ProducerConsumerLink.model_validate(link))
    return ops, links
def _discover_oauth_client_id(job: "ScanJob") -> Optional[str]:
    """Best-effort: recover an OAuth ``client_id`` from any finding's raw payload.

    jsrecon often surfaces the SPA's client_id; with it the auditor can fire the active
    redirect_uri account-takeover probe instead of a metadata-only review.
    """
    for result in job.results:
        for finding in result.findings:
            raw = getattr(finding, "raw", None) or {}
            cid = raw.get("client_id")
            if isinstance(cid, str) and cid.strip():
                return cid.strip()
    return None
def _detect_profile_update_pair(endpoint_map) -> Optional[tuple[str, str]]:
    """Find a ``(profile_url, update_url)`` pair on self-account paths, or None.

    The profile URL is a GET that reads the caller's object; the update URL is a
    write (PUT/PATCH/POST) on a profile-like path. Conservative by design — mass-assign
    WRITES, so a wrong target is worse than no target.
    """
    profile_url: Optional[str] = None
    update_url: Optional[str] = None
    for e in endpoint_map.endpoints:
        if not e.examples:
            continue
        path = e.path_template.lower()
        if not any(h in path for h in _PROFILE_HINTS):
            continue
        method = e.method.upper()
        if method == "GET" and profile_url is None:
            profile_url = e.examples[0]
        elif method in ("PUT", "PATCH", "POST") and update_url is None:
            update_url = e.examples[0]
    if profile_url and update_url:
        return profile_url, update_url
    return None
def _detect_reset_url(endpoint_map) -> Optional[str]:
    """Return the first discovered password-reset request endpoint, or None."""
    for e in endpoint_map.endpoints:
        if not e.examples:
            continue
        path = e.path_template.lower()
        if "password" in path or any(h in path for h in _RESET_HINTS):
            return e.examples[0]
    return None
def _detect_register_url(endpoint_map) -> Optional[str]:
    """Return the first PUBLIC self-registration POST endpoint, or None.

    A signup endpoint is meant to accept anonymous writes — the bug is when it also
    accepts a *privileged* field. Login/reset paths are excluded (they aren't signup).
    """
    for e in endpoint_map.endpoints:
        if not e.examples or e.method.upper() != "POST":
            continue
        segs = _path_segments(e.path_template)
        if "password" in segs or any(h in segs for h in _RESET_HINTS):
            continue
        if any(s in _REGISTER_SEGMENTS for s in segs):
            return e.examples[0]
    return None
def _value_reflected(obj: object, field: str, priv_value: object) -> bool:
    """True if ``field`` appears anywhere in a decoded JSON object set to the
    privileged value (recursive). For bool privileges any truthy value counts; for
    string/list privileges the value must match, so a server default of ``role:user``
    is not mistaken for ``role:admin``."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() == field.lower():
                if priv_value is True and v in (True, "true", "True", 1, "1"):
                    return True
                if isinstance(priv_value, list) and isinstance(v, list) and (
                    set(map(str, priv_value)) & set(map(str, v))
                ):
                    return True
                if isinstance(priv_value, str) and str(v).lower() == priv_value.lower():
                    return True
            if _value_reflected(v, field, priv_value):
                return True
    elif isinstance(obj, list):
        return any(_value_reflected(item, field, priv_value) for item in obj)
    return False
def _register_reflects_privilege(resp: "httpx.Response", field: str, priv_value: object) -> bool:
    """Deterministic oracle: did the signup response echo the created account with the
    privileged field actually set? (Not just present — set to the privileged value.)"""
    try:
        body = resp.json()
    except Exception:
        return False
    return _value_reflected(body, field, priv_value)
def _path_segments(path: str) -> list[str]:
    """Lowercased path segments with any file extension stripped ('login.php'->'login')."""
    segs: list[str] = []
    for raw in (path or "").lower().split("/"):
        raw = raw.strip()
        if not raw:
            continue
        segs.append(raw.rsplit(".", 1)[0] if "." in raw else raw)
    return segs
def _is_auth_or_onboarding_path(path: str) -> bool:
    """True if any path segment is an auth/onboarding/public-intake action that
    legitimately accepts anonymous writes (so an unauth 2xx there is expected)."""
    return any(seg in _AUTH_ONBOARDING_SEGMENTS for seg in _path_segments(path))
def _infra_exposure_coverage(svc: dict, waf_present: bool) -> tuple[dict, Optional[str]]:
    """Self-report for the infra/datastore probe: what it covered and why it may have missed.

    Turns a silent zero into an explicit verdict. Returns a compact coverage summary plus,
    when the apex is WAF-fronted yet NO origin IP was discovered and nothing was found, a
    warning naming the concrete fix — the usual reason a Redis/Mongo-behind-CDN critical is
    missed (the probe only ever saw the edge). This is what tells the user *why* infra came
    back empty instead of leaving them to wonder.
    """
    summary = {
        "hosts_probed": svc.get("hosts_probed", 0),
        "origin_ips_probed": svc.get("origin_ips_probed", 0),
        "ports_per_host": svc.get("ports_per_host", 0),
        "findings": svc.get("findings", 0),
    }
    warning: Optional[str] = None
    if waf_present and not summary["origin_ips_probed"] and not summary["findings"]:
        warning = (
            "infra/datastore probe saw only the WAF/CDN edge — no origin IP was discovered, "
            "so datastores (Redis/Mongo/Elasticsearch/…) on the hidden origin were never "
            "reached. Set VULNSCAN_SHODAN_API_KEY / VULNSCAN_SECURITYTRAILS_API_KEY, or add "
            "the origin IP to scope, to probe it."
        )
    return summary, warning
def _distinctive_markers(html: str) -> set[str]:
    """Stable tokens identifying a specific app: <title> + shipped JS bundle names."""
    markers: set[str] = set()
    m = re.search(r"<title[^>]*>([^<]{4,120})</title>", html or "", re.I)
    if m:
        markers.add("title:" + m.group(1).strip().lower())
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js)["\']', html or "", re.I)[:8]:
        markers.add("js:" + src.rsplit("/", 1)[-1].lower())
    return markers
def _fanout_host_timeout(per_host_timeout: int, waf_present: bool) -> int:
    """Per-host scan budget for the deep host fan-out.

    A WAF/tarpit throttles+challenges the scanner, so the flat ``fanout_per_host_timeout``
    (default 180s) gets even a severity-filtered, tech-targeted Nuclei run killed
    mid-flight. WAF-fronted hosts get 1.5x headroom, hard-capped at 300s so the
    SEQUENTIAL fan-out (≤ ``max_fanout_hosts``) can never blow the deep-scan budget;
    unfronted hosts keep the lean flat budget.
    """
    if not waf_present:
        return per_host_timeout
    return min(int(per_host_timeout * 1.5), 300)
def _numeric_id_endpoints(endpoint_map):
    """Yield (endpoint, url, id_int, id_span) for GET endpoints whose URL holds a numeric id."""
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        matches = list(_NUMERIC_ID_RE.finditer(url))
        if not matches:
            continue
        last = matches[-1]
        out.append((e, url, int(last.group(1)), last.span(1)))
    return out
def _swap_id(url: str, span: tuple[int, int], new_id: int) -> str:
    return url[:span[0]] + str(new_id) + url[span[1]:]
def _body_sig(content: bytes) -> str:
    return hashlib.sha1(content or b"").hexdigest()
def _numeric_query_id_endpoints(endpoint_map):
    """Yield (endpoint, url, param_name, id_int) for GET endpoints whose QUERY STRING
    carries a numeric id-shaped parameter (``?userId=42``, ``?studentId=7``) — the
    injection point ``_numeric_id_endpoints`` (path-only) cannot see. UUID-shaped
    values are intentionally out of scope here: sequential neighbour-guessing (the
    oracle below) only makes sense for numeric ids; a UUID cross-user swap needs a
    second known identity's real id, which requires the 2-role provisioner pairing
    (tracked separately, not this sweep).
    """
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        query = urlparse(url).query
        for name, value in parse_qsl(query, keep_blank_values=True):
            if _ID_QUERY_PARAM_RE.match(name) and value.isdigit():
                out.append((e, url, name, int(value)))
    return out
def _swap_query_id(url: str, param: str, new_id: int) -> str:
    parts = urlparse(url)
    q = [(k, str(new_id)) if k == param else (k, v)
         for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunparse(parts._replace(query=urlencode(q)))
def _id_taking_write_endpoints(endpoint_map) -> list:
    """Yield write endpoints that reference an object by id — the action-BOLA surface.

    Returns ``(endpoint, base_url, swap_url_fn, base_id_str, is_numeric)`` for every
    distinct POST/PUT/PATCH/DELETE endpoint whose concrete example carries an object id
    in the PATH (numeric ``/orders/1002`` or a v4/v1 UUID) or in a QUERY id-parameter
    (``?order_id=1002``). ``swap_url_fn(new_id_str) -> url`` produces the same request
    aimed at a different object. Unlike ``_stage_bola_write_escalation`` (which only
    escalates an already-confirmed READ BOLA), this enumerates the write surface
    independently — the 41.7% action-level BOLA class (arxiv 2605.25865) has no read
    twin to seed from.
    """
    out: list = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if e.method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or not e.examples:
            continue
        url = e.examples[0]
        key = f"{e.method.upper()} {e.path_template}"
        if key in seen:
            continue
        # Path id first (UUID is more specific than a bare integer, so match it first).
        uuid_m = list(_UUID_PATH_RE.finditer(url))
        num_m = list(_NUMERIC_ID_RE.finditer(url))
        if uuid_m:
            span = uuid_m[-1].span(1)
            base_id, is_numeric = uuid_m[-1].group(1), False
            out.append((e, url,
                        lambda nid, u=url, s=span: _swap_id(u, s, nid),
                        base_id, is_numeric))
            seen.add(key)
            continue
        if num_m:
            span = num_m[-1].span(1)
            base_id, is_numeric = num_m[-1].group(1), True
            out.append((e, url,
                        lambda nid, u=url, s=span: _swap_id(u, s, nid),
                        base_id, is_numeric))
            seen.add(key)
            continue
        # Query id parameter (?order_id=1002 / ?userId=<uuid>).
        for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
            if value and _ID_QUERY_PARAM_RE.match(name):
                is_numeric = value.isdigit()
                out.append((e, url,
                            lambda nid, u=url, p=name: _swap_query_id(u, p, nid),
                            value, is_numeric))
                seen.add(key)
                break
    return out
def _victim_id_candidates(base_id: str, is_numeric: bool, foreign_ids: list) -> list:
    """Ids to try in place of ``base_id`` when probing action-BOLA (a foreign object).

    Numeric ids get sequential neighbours (±1/±2, the cheapest cross-user guess) plus any
    foreign integer ids the target already leaked; UUID/opaque ids can't be neighbour-
    guessed, so only real foreign ids from the pool are usable.
    """
    out: list[str] = []
    if is_numeric:
        try:
            n = int(base_id)
            for delta in (1, -1, 2, -2):
                cand = n + delta
                if cand >= 0 and cand != n:
                    out.append(str(cand))
        except ValueError:
            logger.debug("suppressed exception", exc_info=True)
    for fid in foreign_ids:
        if fid and str(fid) != str(base_id) and str(fid) not in out:
            out.append(str(fid))
    return out
def _admin_privileged_get_endpoints(endpoint_map) -> list:
    """Distinct GET endpoints whose path looks administrative/privileged."""
    from ..access_control.heuristics import is_privileged_path

    out: list = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        if not is_privileged_path(e.path_template):
            continue
        if e.path_template in seen:
            continue
        seen.add(e.path_template)
        out.append((e, e.examples[0]))
        if len(out) >= _ADMIN_SWEEP_MAX:
            break
    return out
def _is_admin_content(resp, body: str, html_markers_ok: bool = True) -> bool:
    """True if the response is real admin content (rendered UI, admin JSON, or analytics).

    ``html_markers_ok=False`` suppresses the HTML-marker branch — used when the site's
    own catch-all shell already trips those markers (a client-rendered SPA ships the
    admin/nav/i18n vocabulary to every route), so only an admin-shaped JSON body is
    decisive and the HTML markers prove nothing.

    Three JSON signals, any one decisive:
    1. ≥2 user-management keys (is_admin/role/users/…) — classic admin panel.
    2. A magnitude-oracle hit (``totalXxx > 10K``) — an analytics/stats dashboard whose
       body IS the mass-data proof (a reference target P0-02: ``totalEnrollments: 102900``). These carry
       NO user-mgmt keys, so branch 1 misses them entirely.
    3. A scale-pagination hit (``total/count > 100K``) — a mass-collection dashboard.
    """
    if html_markers_ok and not _SPA_SHELL_RE.search(body) and _ADMIN_SWEEP_DASH_RE.search(body):
        return True
    ct = (resp.headers.get("content-type") or "").lower()
    if "json" in ct and len(body) > 20:
        low = body[:8192].lower()
        if sum(1 for k in _ADMIN_SWEEP_JSON_KEYS if k in low) >= 2:
            return True
        # Analytics/stats dashboards leak mass-scale numbers, not user-mgmt keys. A
        # magnitude or scale hit on a privileged-path JSON body is decisive admin content.
        try:
            from .body_oracles import magnitude_oracle, scale_pagination_oracle
            if magnitude_oracle(body, max_hits=1) or scale_pagination_oracle(body) is not None:
                return True
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
    return False
def _credential_mint_endpoints(endpoint_map):
    """POST endpoints whose path matches a known credential-minting pattern."""
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "POST" or not e.examples:
            continue
        path_lower = e.path_template.lower()
        if any(hint in path_lower for hint in _CREDENTIAL_MINT_PATH_HINTS):
            out.append(e)
    return out
def _webhook_provider_name(url: str) -> str:
    path = urlparse(url).path.lower()
    for prov in _WEBHOOK_PROVIDERS:
        if prov in path:
            return prov
    return ""
def _webhook_structured_payload(provider: str) -> bytes:
    return json.dumps(_WEBHOOK_PAYLOADS.get(provider, _WEBHOOK_PAYLOAD_DEFAULT)).encode()
def _webhook_sig_header(provider: str) -> str:
    return _WEBHOOK_SIG_HEADERS.get(provider, _WEBHOOK_SIG_HEADER_DEFAULT)
def _is_webhook_processed(resp: httpx.Response) -> bool:
    """True when the response indicates the handler was reached (not auth-rejected or bare crash)."""
    st = resp.status_code
    if st in (401, 403, 404, 405, 301, 302):
        return False
    if st >= 500:
        return False  # bare server error; could be a catch-all crash, not business logic
    if st in (200, 201, 202, 422):
        return len(resp.content or b"") >= 1
    return False
def _webhook_targets(endpoint_map) -> list[str]:
    base = endpoint_map.base_url.rstrip("/")
    targets: list[str] = []
    seen: set[str] = set()

    def add(u: str) -> None:
        if u not in seen:
            seen.add(u)
            targets.append(u)

    for e in endpoint_map.endpoints:
        if not e.examples:
            continue
        if any(h in e.path_template.lower() for h in _WEBHOOK_HINTS):
            add(e.examples[0])
    for prov in _WEBHOOK_PROVIDERS:
        add(f"{base}/api/{prov}/postback")
        add(f"{base}/api/{prov}/webhook")
        add(f"{base}/api/{prov}/callback")
    return targets
def _prod_host(host: str) -> Optional[str]:
    """Strip a dev/staging marker from the leftmost label to get the prod-equivalent host."""
    labels = host.split(".")
    if len(labels) < 2:
        return None
    first = labels[0]
    m = _DEV_LABEL_RE.match(first)
    if not m:
        return None
    token = m.group(1)
    if first == token:  # whole leftmost label is the dev marker → drop it
        rest = labels[1:]
        return ".".join(rest) if len(rest) >= 2 else None
    stripped = first[len(token):].lstrip("-.")  # "dev4-checkout" → "checkout"
    if not stripped:
        return None
    return ".".join([stripped] + labels[1:])
def _collection_post_endpoints(endpoint_map):
    """POST endpoints that create a collection member (path ends in a resource, not an id)."""
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "POST" or not e.examples:
            continue
        path = e.path_template.rstrip("/")
        if path.endswith("}") or _NUMERIC_ID_RE.search(path + "/"):
            continue
        if not any(seg in path for seg in ("/api/", "/v1/", "/v2/")):
            continue
        out.append(e)
    return out
def _interesting_bucket_keys(listing_text: str) -> list[str]:
    """Object keys from an open listing worth secret-scanning (extension / name signal)."""
    keys: list[str] = []
    for m in _S3_KEY_RE.finditer(listing_text):
        key = m.group(1).strip()
        if not key or key.endswith("/"):
            continue
        low = key.lower()
        if low.endswith(_BUCKET_FILE_EXTS) or any(h in low for h in _BUCKET_FILE_HINTS):
            if key not in keys:
                keys.append(key)
        if len(keys) >= _BUCKET_MAX_FILES:
            break
    return keys
async def _scan_open_bucket_files(
    client: "httpx.AsyncClient", bucket_url: str, listing_text: str
) -> list[Finding]:
    """Fetch a bounded set of interesting files from an OPEN bucket and secret-scan them.

    This is the a reference target C1 chain: a listable bucket is not just an info leak — the
    files inside it (``crm.php``, ``.env``, backups) frequently carry live credentials.
    Read-only anonymous GETs, size-capped; raw file bodies are scanned then discarded.
    """
    from urllib.parse import quote

    bucket_host = urlparse(bucket_url).hostname or ""
    out: list[Finding] = []
    for key in _interesting_bucket_keys(listing_text):
        file_url = bucket_url.rstrip("/") + "/" + quote(key, safe="/")
        try:
            resp = await client.get(
                file_url, headers={"User-Agent": _LIVENESS_UA}, timeout=8.0)
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            continue
        if resp.status_code != 200:
            continue
        body = resp.text[:_BUCKET_FILE_SCAN_BYTES]
        matched: list[str] = []
        if _SENTRY_DSN_RE.search(body):
            matched.append("sentry-dsn")
        for pat in _CRED_PATTERNS:
            if pat.search(body):
                matched.append(pat.pattern[:50])
        if matched:
            out.append(_bucket_secret_finding(file_url, bucket_host, matched))
    return out
# ---------------------------------------------------------------------------
# Stage: insecure file upload (VRT server_security_misconfiguration.unsafe_file_upload)
# ---------------------------------------------------------------------------
def _upload_field_names(ep) -> list[str]:
    """Ordered multipart field names to try for one endpoint.

    The endpoint's own upload-looking param names come first (a server that names
    its file field ``avatar`` usually rejects everything else), then the generic
    fallbacks — deduped and capped so the attempt budget stays bounded.
    """
    ordered: list[str] = []
    for p in ep.params:
        if _UPLOAD_HINT_RE.search(p.name):
            ordered.append(p.name)
    for name in _UPLOAD_FIELD_FALLBACKS:
        ordered.append(name)
    seen: set[str] = set()
    out: list[str] = []
    for name in ordered:
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out[:_MAX_UPLOAD_FIELDS]
def _upload_payloads(marker: str) -> list[dict]:
    """Build the marker-carrying PoC files.

    Each file is BENIGN — the PHP variants only ``echo`` the marker and a computed
    product (no shell, no side effect), the SVG/HTML only carry an inert ``<script>``
    comment. What proves the bug is what the server does with the file on read-back,
    never the file itself.
    """
    # Two distinctive operands derived from the marker → a 5-6 digit product that
    # cannot appear in the source verbatim (source puts ``"; echo `` between them).
    n1 = 200 + int(marker[0:2], 16)
    n2 = 300 + int(marker[2:4], 16)
    product = n1 * n2
    # Executed PHP concatenates marker+product with nothing between → this exact
    # string can ONLY appear in the response if the code ran (zero-FP RCE oracle).
    exec_proof = f"{marker}{product}"
    # A leading image magic-byte tricks naive content-sniffing upload filters; PHP
    # emits everything before ``<?php`` literally, so it does not break execution.
    php_src = (f'GIF89a<?php echo "{marker}"; echo {n1}*{n2}; ?>').encode()
    svg_src = (
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'xmlns:xlink="http://www.w3.org/1999/xlink">'
        f'<script>/*{marker}*/</script><text x="0" y="20">{marker}</text></svg>'
    ).encode()
    html_src = (
        f'<!doctype html><html><body>'
        f'<script>/*{marker}*/</script><h1>{marker}</h1></body></html>'
    ).encode()
    # Additional bypass variants
    php5_src = php_src  # same content, extension triggers legacy handler
    php7_src = php_src
    return [
        # Standard probes
        {"kind": "php_rce",   "ext": ".php",   "ct": "image/jpeg",    "body": php_src,  "exec_proof": exec_proof},
        {"kind": "phtml_rce", "ext": ".phtml", "ct": "image/png",     "body": php_src,  "exec_proof": exec_proof},
        # Case-variation bypass (some filters are case-sensitive)
        {"kind": "PHP_rce",   "ext": ".PHP",   "ct": "image/jpeg",    "body": php_src,  "exec_proof": exec_proof},
        {"kind": "Php_rce",   "ext": ".Php",   "ct": "image/jpeg",    "body": php_src,  "exec_proof": exec_proof},
        # Double-extension bypass (server executes by last PHP ext found in config)
        {"kind": "jpg_php",   "ext": ".jpg.php",   "ct": "image/jpeg","body": php_src,  "exec_proof": exec_proof},
        {"kind": "png_php",   "ext": ".png.php",   "ct": "image/png", "body": php_src,  "exec_proof": exec_proof},
        # Legacy extension handlers
        {"kind": "php5_rce",  "ext": ".php5",  "ct": "image/jpeg",    "body": php5_src, "exec_proof": exec_proof},
        {"kind": "php7_rce",  "ext": ".php7",  "ct": "image/jpeg",    "body": php7_src, "exec_proof": exec_proof},
        {"kind": "shtml_rce", "ext": ".shtml", "ct": "text/html",     "body": php_src,  "exec_proof": exec_proof},
        # Null-byte bypass (%00 terminates PHP's extension check on older stacks)
        {"kind": "null_php",  "ext": ".php\x00.jpg", "ct": "image/jpeg", "body": php_src, "exec_proof": exec_proof},
        # Apache .htaccess override (if upload dir allows .htaccess)
        {"kind": "htaccess",  "ext": ".htaccess", "ct": "text/plain",
         "body": b"AddType application/x-httpd-php .jpg\n", "exec_proof": None},
        # XSS probes
        {"kind": "svg_xss",  "ext": ".svg",  "ct": "image/svg+xml", "body": svg_src,  "exec_proof": None},
        {"kind": "html_xss", "ext": ".html", "ct": "text/html",     "body": html_src, "exec_proof": None},
    ]
def _walk_strings(node) -> list[str]:
    """Yield every string leaf in a nested dict/list (upload responses nest the URL)."""
    out: list[str] = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            out.extend(_walk_strings(v))
    elif isinstance(node, (list, tuple)):
        for v in node:
            out.extend(_walk_strings(v))
    return out
def _upload_candidate_urls(resp, base_url: str, marker: str) -> list[str]:
    """Locate where the just-uploaded file was stored, from the upload response.

    Strongest signal: the response echoes back a URL/path containing our marker
    (the server kept our filename). Fallbacks: url-looking JSON string fields and a
    Location header. Everything is resolved to an absolute URL; wrong guesses simply
    fail the read-back oracle, so this stays permissive without costing precision.
    """
    text = resp.text or ""
    raw: list[str] = []
    # 1) Any token embedding our marker — the stored path when the name is kept.
    for m in re.finditer(
        r"[A-Za-z0-9_\-./:%]*" + re.escape(marker) + r"[A-Za-z0-9_\-./:%?=&]*", text
    ):
        raw.append(m.group(0))
    # 2) URL-ish JSON string fields (url/path/location/src, or any *.ext value).
    try:
        for v in _walk_strings(resp.json()):
            if not isinstance(v, str) or len(v) > 2048:
                continue
            if v.startswith(("http://", "https://", "/")) and (
                "." in v.rsplit("/", 1)[-1] or _UPLOAD_HINT_RE.search(v)
            ):
                raw.append(v)
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
    # 3) Location header (201 Created).
    loc = resp.headers.get("location") or resp.headers.get("Location")
    if loc:
        raw.append(loc)

    out: list[str] = []
    seen: set[str] = set()
    for c in raw:
        c = c.strip().strip('"').strip("'").strip()
        if not c:
            continue
        absu = urljoin(base_url, c)
        if absu.startswith(("http://", "https://")) and absu not in seen:
            seen.add(absu)
            out.append(absu)
    return out[:_MAX_UPLOAD_CONFIRM_URLS]
def _is_plaintext_password_value(value: str) -> bool:
    """True if ``value`` looks like a real (non-hash, non-empty, non-masked) password."""
    if not value or len(value) < 3:
        return False
    if value.lower() in ("null", "none", "***", "redacted", "hidden", "false", "true"):
        return False
    return not _HASH_LIKE_VALUE_RE.match(value)
def _is_credential_scannable(url: str, resp) -> bool:
    """False for static build artifacts / non-data bodies that trip the field oracles.

    credential_scan's oracles (bulk-dump, plaintext-password, cred-material) target
    JSON/data API responses. A minified JS/CSS bundle is a PUBLIC build artifact full of
    i18n label strings (``"password":"Password"``, ``"confirmPassword":…``) and variable
    names that false-positive the password-field / bulk-cred regexes into phantom CRITs
    (app.example.com ``_next/static/chunks/app/layout-*.js``). Secrets that genuinely live
    in JS are jsrecon's remit (entropy/keyed patterns), not this DB-dump oracle — so skip
    static assets and javascript/css/font/image content-types outright.
    """
    if _STATIC_ASSET_PATH_RE.search(urlparse(url).path or ""):
        return False
    # getattr-guarded: real httpx.Response always carries .headers, but stay robust to
    # lightweight response stand-ins (tests, cached bodies) that may omit it.
    headers = getattr(resp, "headers", None) or {}
    ctype = (headers.get("content-type") or "").lower()
    if any(t in ctype for t in ("javascript", "ecmascript", "text/css",
                                "font/", "image/", "application/wasm")):
        return False
    return True
def _seat_chain_role(
    role_manager: "Optional[RoleManager]",
    target_roles: "Optional[list[str]]",
    result,
    host: str,
) -> Optional[str]:
    """Seat a confirmed forged/leaked credential as a live BEARER role.

    Turns a one-shot "we forged access" finding into a persistent identity the
    authenticated authz stages (BOLA/BFLA/mass-assign) run as — the whole point of
    cred-reuse: behind-login is where the dense crits live and the #1 empty-result
    cause is having no session there. This runs in the provisioning phase (stage
    "0a-quinquies"), BEFORE the authed re-crawl and every authz stage, so the
    in-place append to ``target_roles`` is picked up by all of them (and the seated
    role gets its own authed re-crawl). Conservative privilege=1 (a normal authed
    identity) — we don't assume the forged ``is_admin`` claim was honoured. Fully
    defensive: any failure just means the finding is reported without a seated session.
    """
    if role_manager is None or target_roles is None:
        return None
    token = getattr(result, "session_token", None)
    if not token:
        return None
    try:
        from ..auth.models import AuthType, RoleConfig, Session

        idx = sum(1 for r in target_roles if r.startswith("cred_reuse_"))
        _kind = {
            "jwt_signing_key": "jwt", "oauth_client_secret": "oauth",
            "raw_bearer": "bearer", "supabase_anon": "supabase",
        }.get(result.secret_type, "cred")
        name = f"cred_reuse_{_kind}_{idx + 1}"
        cfg = RoleConfig(
            name=name, auth_type=AuthType.BEARER, token=token,
            privilege=1, token_ttl=None,
        )
        session = Session(
            role=name, token=token,
            headers={"Authorization": f"Bearer {token}"},
        )
        role_manager.add_role(cfg, session=session, overwrite=True)
        if name not in target_roles:
            target_roles.append(name)
        logger.info("secret_chain: seated cred-reuse role '%s' on %s", name, host)
        return name
    except Exception as exc:  # defensive: seating must never break the stage
        logger.debug("secret_chain: failed to seat cred-reuse role: %s", exc)
        return None


def _authed_jsrecon_delta(anon_result, authed_result, base_url: str, role: str | None = None):
    """(new_endpoints, new_secret_findings) the AUTHED jsrecon surfaced beyond the
    anonymous pre-deep-scan run — the admin/behind-login lazy-chunk + source-map surface.

    A modern SPA lazy-loads its admin route chunks and serves source maps only to a
    logged-in (often admin) session, so the anonymous jsrecon never fetched them. Re-run
    under the session and fold in only the DELTA: routes the anon run did not see (with
    recovered methods or UNKNOWN for the authz stages to probe) and secret findings whose (type, masked) the
    anon run did not report (tagged ``authed-bundle``). Pure — no IO, unit-tested.
    """
    anon_routes = set(getattr(anon_result, "routes", []) or []) if anon_result else set()
    anon_secret_ids: set[str] = set()
    if anon_result:
        for s in getattr(anon_result, "secrets", []) or []:
            anon_secret_ids.add(f"jsrecon-secret-{s.type}-{s.masked}")

    base = (base_url or "").rstrip("/")
    api_base = (getattr(authed_result, "base_url", None) or base).rstrip("/")
    parsed_api, parsed_target = urlparse(api_base), urlparse(base)
    if (parsed_api.hostname and parsed_target.hostname
            and _registrable(parsed_api.hostname) != _registrable(parsed_target.hostname)):
        # Keep the existing same-registrable-domain fence for JS-derived bases.
        api_base = base
    new_eps: list = []
    seen: set[str] = set()
    for path in getattr(authed_result, "routes", []) or []:
        if not path.startswith("/") or path in anon_routes or path in seen:
            continue
        seen.add(path)
        methods = getattr(authed_result, "route_methods", {}).get(path) or ["UNKNOWN"]
        api_parsed = urlparse(api_base)
        if api_parsed.scheme and api_parsed.netloc:
            if path.startswith(("/api", "/rest", "/graphql", "/auth", "/oauth", "/v1", "/v2")):
                api_origin = api_parsed._replace(path="", params="", query="", fragment="").geturl()
                resolved = f"{api_origin.rstrip('/')}{path}"
            else:
                resolved = f"{api_base}{path}"
        else:
            resolved = f"{base}{path}" if base else path
        for method in methods:
            method = str(method or "UNKNOWN").upper()
            new_eps.append(Endpoint(
                method=method, path_template=path,
                examples=[resolved] if resolved.startswith(("http://", "https://")) else [],
                source="jsrecon", observations=[EndpointObservation(
                    source="jsrecon", route_type="static", method=method,
                    original_url=path, resolved_url=resolved,
                    evidence_ref=f"authed-jsrecon:{getattr(authed_result, 'job_id', '')}:{path}",
                    role_context={"role": role} if role else {},
                )],
            ))

    new_secrets: list = []
    for f in getattr(authed_result, "findings", []) or []:
        tid = (getattr(f, "raw", {}) or {}).get("template-id", "")
        if tid.startswith("jsrecon-secret-") and tid not in anon_secret_ids:
            if "authed-bundle" not in f.tags:
                f.tags.append("authed-bundle")
            new_secrets.append(f)
    return new_eps, new_secrets


async def _stage_authed_jsrecon(
    job, endpoint_map, role_manager, target_roles: list, settings, anon_result,
    job_manager=None,
):
    """Re-run jsrecon as the highest-privilege role so admin lazy-chunks + source maps
    served only to a logged-in session enter the surface. Returns
    ``(new_endpoints, new_secret_findings, stats)``; never raises fatally."""
    from ..jsrecon import JsReconAnalyzer

    role = max(target_roles, key=lambda r: role_manager.privilege_of(r))
    session = await role_manager.get_session(role)
    from ..auth.models import origin_key
    if origin_key(session.origin) != origin_key(job.target):
        return [], [], {"ok": True, "skipped": "principal_origin_mismatch",
                        "role": role, "new_routes": 0, "new_secrets": 0}
    headers = dict(getattr(session, "headers", {}) or {})
    cookies = dict(getattr(session, "cookies", {}) or {})
    if not headers and not cookies:
        return [], [], {"ok": True, "skipped": "role carries no session headers/cookies",
                        "role": role, "new_routes": 0, "new_secrets": 0}
    cfg = settings.jsrecon_config()
    client = httpx.AsyncClient(
        headers=headers, cookies=cookies, timeout=cfg.request_timeout,
        follow_redirects=True, verify=False,  # noqa: S501
    )
    analyzer = JsReconAnalyzer(cfg, client=client)
    try:
        queue = job_manager.continuation_queue(job.job_id) if job_manager else None
        scope_guard = None
        if job_manager is not None:
            from ..scope_guard import ScopeGuard
            scope_guard = ScopeGuard(job_manager._settings)

        def is_allowed(url: str, context: dict[str, str]) -> bool:
            if scope_guard is None:
                return origin_key(url) == origin_key(job.target)
            try:
                scope_guard.validate(
                    url, job_manager._settings.scope_token,
                    actor=f"jsrecon:{role}",
                )
                return True
            except Exception:
                return False

        authed = await analyzer.analyze(
            job.job_id, job.target, continuation_queue=queue,
            is_allowed=is_allowed,
            auth_context={"role": role, "auth_state": "authenticated"},
            artifact_loader=(lambda ref: job_manager.load_recon_artifact(job.job_id, ref))
            if job_manager else None,
            artifact_saver=(lambda ref, body: job_manager.save_recon_artifact(job.job_id, ref, body))
            if job_manager else None,
        )
    finally:
        await analyzer.close()
    new_eps, new_secs = _authed_jsrecon_delta(
        anon_result, authed, endpoint_map.base_url, role=role,
    )
    return new_eps, new_secs, {
        "ok": True, "role": role,
        "authed_bundles": authed.stats.get("bundles", 0),
        "new_routes": len(new_eps), "new_secrets": len(new_secs),
    }
def _extract_api_paths_from_sourcemap(text: str, base_url: str) -> list:
    """Extract API-looking paths from a source map's sourcesContent and add as Endpoints.

    Returns a list of :class:`~leo.discovery.models.Endpoint` instances
    ready to merge into the EndpointMap so every subsequent stage (authz, BOLA,
    unauth-write, etc.) sees the routes the source map reveals.
    """
    from ..discovery.models import Endpoint, EndpointObservation  # lazy import — avoid cycle at module level

    paths: set[str] = set()
    for m in _SOURCEMAP_API_PATH_RE.finditer(text):
        p = m.group(1) or m.group(2) or m.group(3) or ""
        p = p.strip().rstrip("?&")
        # Normalize path templates: /users/123 → /users/{id}
        p_norm = re.sub(r"/\d{1,15}(?=[/?#]|$)", "/{id}", p)
        if len(p_norm) > 2:
            paths.add(p_norm)

    parsed_base = urlparse(base_url)
    host_prefix = f"{parsed_base.scheme}://{parsed_base.netloc}"
    endpoints = []
    for path in sorted(paths)[:200]:  # cap so a giant map doesn't blow up
        endpoints.append(Endpoint(
            path_template=path,
            method="UNKNOWN",
            examples=[host_prefix + path],
            source="source_map",
            observations=[EndpointObservation(
                source="source_map", route_type="static", method="UNKNOWN",
                original_url=path, resolved_url=host_prefix + path,
                evidence_ref=f"source-map:{base_url}:{hashlib.sha256(text.encode()).hexdigest()[:16]}",
            )],
        ))
    return endpoints
async def _fetch_home_and_js(
    target: str, *, max_js: int = 6, timeout: float = 10.0
) -> list[str]:
    """Fetch the homepage + a few same-domain JS bundles; return their text bodies.

    Best-effort, bounded, evasion-aware, and never raises — returns ``[]`` on failure.
    Off-domain CDNs are skipped. Used by passive text-mining stages (OAuth authorize-URL
    + third-party-scope discovery) that need the shipped client, not just crawled routes.
    """
    from .. import evasion as _evasion

    base = (target or "").rstrip("/")
    parsed = urlparse(base if "://" in base else f"https://{base}")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    reg = _registrable(parsed.hostname or "")
    kwargs = _evasion.patch_client_kwargs({
        "follow_redirects": True, "timeout": timeout, "verify": False,  # noqa: S501
    })
    headers = _evasion.get_headers()
    headers.setdefault("User-Agent", _LIVENESS_UA)
    bodies: list[str] = []
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            try:
                home = await client.get(origin + (parsed.path or "/"), headers=headers)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                return []
            bodies.append(home.text)
            fetched = 0
            for m in _SCRIPT_SRC_RE.finditer(home.text):
                if fetched >= max_js:
                    break
                src = m.group(1)
                if src.startswith("//"):
                    src = f"{parsed.scheme}:" + src
                elif src.startswith("/"):
                    src = origin + src
                elif not src.startswith("http"):
                    src = origin + "/" + src
                shost = urlparse(src).hostname or ""
                if shost and _registrable(shost) != reg:
                    continue  # off-domain CDN — don't fetch
                try:
                    js = await client.get(src, headers=headers)
                    bodies.append(js.text)
                    fetched += 1
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
    except Exception:
        return bodies
    return bodies
def _privileged_register_candidates(base_url: str) -> list[str]:
    base = base_url.rstrip("/")
    return [
        f"{base}{prefix}/{role_word}"
        for prefix in _REGISTER_BASE_PREFIXES
        for role_word in _PRIVILEGED_ROLE_WORDS
    ]
# --- Phase 1.6: path traversal in an uploaded file's FILENAME ---------------
def _upload_endpoints(endpoint_map) -> list:
    """POST endpoints whose path suggests a file-upload handler."""
    return [
        e for e in endpoint_map.endpoints
        if e.method.upper() == "POST" and e.examples and "upload" in e.path_template.lower()
    ]
def _extract_upload_url(base: str, body: str, token: str) -> Optional[str]:
    """Find a URL/path in ``body`` that carries our unique upload ``token``."""
    for m in _URL_IN_TEXT_RE.finditer(body):
        candidate = m.group(1)
        if token in candidate:
            if candidate.startswith("http"):
                return candidate
            return base.rstrip("/") + "/" + candidate.lstrip("/")
    return None
def _orm_error_writable_endpoints(endpoint_map) -> list:
    return [
        e for e in endpoint_map.endpoints
        if e.method.upper() in ("POST", "PUT", "PATCH") and e.examples
    ]
def _state_change_endpoints(endpoint_map) -> list:
    """Write endpoints (POST/PUT/PATCH/DELETE) whose path names a state-change verb."""
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or not e.examples:
            continue
        path_lower = e.path_template.lower()
        if any(verb in path_lower for verb in _STATE_CHANGE_VERBS):
            out.append(e)
    return out


# High-confidence platform → DBMS map for the sqlmap ``--dbms`` hint. A wrong hint
# is harmful (sqlmap then tests ONLY that engine and misses SQLi in another), so this
# is DELIBERATELY restricted to backends whose datastore is fixed and known: Supabase /
# Hasura / PostgREST are always PostgreSQL; PocketBase is always SQLite. Multi-DB
# backends (Strapi, Directus) and NoSQL (Firebase) get no hint — sqlmap auto-detects.
_PLATFORM_DBMS = {
    "supabase": "postgresql",
    "hasura": "postgresql",
    "postgrest": "postgresql",
    "pocketbase": "sqlite",
}


def _dbms_hint(job) -> str | None:
    """Return a sqlmap ``--dbms`` value derived from the job's detected platform, else None.

    Uses only the already-computed platform fingerprint (``job._target_model["platform"]``,
    seeded by the deep pass's ``_apply_platform_fp`` / ``set_target_model``) — no extra
    probes. Narrowing sqlmap to the right engine skips the wrong-DBMS detection phases;
    it is gated to high-confidence fixed-datastore platforms so it never suppresses a real
    finding by guessing the engine wrong.
    """
    try:
        model = getattr(job, "_target_model", None) or {}
        platform = (model.get("platform") or "").strip().lower()
    except Exception:  # defensive: a malformed model must never break the flood stage
        return None
    return _PLATFORM_DBMS.get(platform)
