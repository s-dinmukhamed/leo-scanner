"""Deep/ultra scan orchestration runners — the background passes full_scan/quick_scan/ultra_scan launch after returning a job_id. Import singletons from .state and shared helpers from .helpers."""

from __future__ import annotations

import asyncio
import logging
import os
from .. import job_store


from ..auth import AuthError, ScanAuth
from ..deepscan import run_deep_scan
from ..ultrascan import run_ultra_scan
from ..oast import build_oast_client
from ..discovery import DISCOVERY_SCANNER
from ..exposure import EXPOSURE_SCANNER
from ..jsrecon import JSRECON_SCANNER
from ..models import JobStatus
from ..scanners import blanket_scanner_options, blanket_scanners
from ..scope_guard import ScopeError
from ..wafdetect import detect_waf

from .state import *  # noqa: F401,F403
from .helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.scan_runner")

__all__ = [
    '_deep_scan_job',
    '_deep_after_job',
    '_ultra_scan_job',
    '_ultra_after_job',
    '_start_full_scan',
]


async def _deep_scan_job(
    job_id: str,
    roles: list[str] | None = None,
    active: bool = False,
    auto_provision: bool | None = None,
    surface_scan: bool = True,
    host_fanout: bool = True,
) -> dict:
    """Run the deep-detector chain over a job and store its summary."""
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    # Live OOB collector for blind-class confirmation (reset-poison, stored-XSS-cross-
    # role, blind SSRF/XXE/Log4Shell). Returns None when OAST is disabled/unconfigured/
    # interactsh-client is absent, in which case those stages skip honestly — deep_scan
    # never fails for lack of it. Mirrors _ultra_scan_job's identical pattern below.
    oast_client = await build_oast_client(settings)
    def checkpoint(partial):
        _deep_summaries[job_id] = partial
        job_store.save_job(settings.work_dir, job)
        job_store.atomic_json(settings.work_dir / job_id / "deep-summary.json", partial)
    try:
        summary = await run_deep_scan(
            job=job,
            job_manager=job_manager,
            role_manager=role_manager,
            access_control_agent=access_control_agent,
            bola_agent=bola_agent,
            settings=settings,
            roles=roles,
            active=active,
            auto_provision=(
                settings.auto_provision if auto_provision is None else auto_provision
            ),
            oast_client=oast_client,
            surface_scan=surface_scan,
            host_fanout=host_fanout,
            on_progress=checkpoint,
        )
    finally:
        if oast_client is not None:
            try:
                await oast_client.close()
            except Exception:  # defensive: collector teardown must never fail the scan
                logger.exception("deep_scan: OAST client close failed for %s", job_id)
    _deep_summaries[job_id] = summary
    job_store.save_job(settings.work_dir, job)
    job_store.atomic_json(settings.work_dir / job_id / "deep-summary.json", summary)
    return summary
async def _deep_after_job(
    job_id: str, roles: list[str] | None = None, active: bool = False,
    surface_scan: bool = True, host_fanout: bool = True,
    auto_provision: bool | None = None,
) -> None:
    """Wait for a background scan job to finish, then run the deep chain.

    Polls the job status (the surface scanners and discovery run as the job's own
    background task); once it leaves the running states, the combined surface is
    ready for the authenticated/business-logic detectors.
    """
    _deep_in_progress.add(job_id)  # get_scan_status reports the crit pass as in-flight
    try:
        for _ in range(3600):  # ~1h ceiling; jobs finish well within scan_timeout
            job = job_manager.get(job_id)
            if job is None:
                return
            if job.status not in (JobStatus.QUEUED, JobStatus.RUNNING):
                break
            await asyncio.sleep(1)
        # Hard ceiling: deep pass must return before the MCP client's own timeout
        # (~1800s). Without this, stalled recon stages hold the background task for
        # hours — asyncio selector backlog then starves MCP tool responses, causing
        # "Running tools..." to hang even for fast standalone calls.
        _deep_ceiling = float(getattr(settings, "deep_scan_ceiling", 1500) or 1500)
        try:
            summary = await asyncio.wait_for(
                _deep_scan_job(
                    job_id, roles, active=active, surface_scan=surface_scan,
                    host_fanout=host_fanout, auto_provision=auto_provision,
                ),
                timeout=_deep_ceiling,
            )
            logger.info(
                "deep_scan auto-pass for %s: %s critical / %s high",
                job_id, summary.get("critical"), summary.get("high"),
            )
        except asyncio.TimeoutError:
            logger.warning(
                "deep_scan auto-pass hit %ss ceiling for %s — truncated",
                _deep_ceiling, job_id,
            )
        except Exception:  # defensive: the auto-pass must never crash the server
            logger.exception("deep_scan auto-pass failed for %s", job_id)
    finally:
        _deep_in_progress.discard(job_id)
async def _ultra_scan_job(
    job_id: str,
    roles: list[str] | None = None,
    active: bool = True,
    auto_provision: bool | None = None,
    surface_scan: bool = True,
    host_fanout: bool = True,
) -> dict:
    """Run the multi-pass ULTRA harness over a job and store its summary.

    Mirrors :func:`_deep_scan_job` but loops the deep pass through
    ``run_ultra_scan`` (loop-until-dry + completeness critic). The summary is
    stored under the same ``_deep_summaries`` key so verify/correlate/report pick
    it up unchanged.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    # Live OOB collector for blind-class confirmation (reset-poison etc.). Returns
    # None when OAST is disabled / unconfigured / interactsh-client is absent, in
    # which case the OOB stages skip honestly — ultra never fails for lack of it.
    oast_client = await build_oast_client(settings)
    try:
        summary = await run_ultra_scan(
            job=job,
            job_manager=job_manager,
            role_manager=role_manager,
            access_control_agent=access_control_agent,
            bola_agent=bola_agent,
            settings=settings,
            roles=roles,
            active=active,
            auto_provision=(
                settings.auto_provision if auto_provision is None else auto_provision
            ),
            oast_client=oast_client,
            surface_scan=surface_scan,
            host_fanout=host_fanout,
        )
    finally:
        if oast_client is not None:
            try:
                await oast_client.close()
            except Exception:  # defensive: collector teardown must never fail the scan
                logger.exception("ultra: OAST client close failed for %s", job_id)
    _deep_summaries[job_id] = summary
    return summary
async def _ultra_after_job(
    job_id: str, roles: list[str] | None = None, active: bool = True,
    surface_scan: bool = True, host_fanout: bool = True,
) -> None:
    """Wait for a background surface job to finish, then run the ULTRA harness."""
    for _ in range(3600):  # ~1h ceiling; jobs finish well within scan_timeout
        job = job_manager.get(job_id)
        if job is None:
            return
        if job.status not in (JobStatus.QUEUED, JobStatus.RUNNING):
            break
        await asyncio.sleep(1)
    try:
        summary = await _ultra_scan_job(
            job_id, roles, active=active, surface_scan=surface_scan,
            host_fanout=host_fanout,
        )
        ultra = summary.get("ultra") or {}
        logger.info(
            "ultra_scan auto-pass for %s: %s critical / %s high (%s pass(es), %s)",
            job_id, summary.get("critical"), summary.get("high"),
            ultra.get("passes"), ultra.get("stopped"),
        )
    except Exception:  # defensive: the auto-pass must never crash the server
        logger.exception("ultra_scan auto-pass failed for %s", job_id)
async def _start_full_scan(
    target: str,
    role: str | None,
    deep: bool,
    active: bool,
    profile: str,
    host_fanout: bool,
    sessions: list[dict] | None,
) -> dict:
    """Shared setup for ``full_scan`` and ``pentest``.

    Registers imported sessions, picks the scope token, applies the speed profile,
    auto-allowlists the host, validates scope, selects the scanner set, and STARTS the
    surface job. Returns an ``ok`` context dict (the started ``job`` plus every resolved
    flag) or an ``_err`` dict. Does NOT schedule or await the deep pass — the caller
    decides whether to fire it in the background (full_scan) or await it inline
    (pentest). Behaviour is identical to the setup that used to live inline in
    full_scan, so both entrypoints stay in lock-step.
    """
    # 0) Behind-login in one call: register each provided browser session as a scan
    #    principal (with its canary) up front, so the deep pass's authed re-crawl +
    #    cross-user access-control/BOLA run against them automatically. Two sessions
    #    (each with its email as canary) → decisive zero-FP horizontal IDOR.
    registered_roles: list[str] = []
    canaries_set = 0
    for s in sessions or []:
        try:
            _register_session(
                s.get("role", ""), s.get("cookie", ""), s.get("authorization", ""),
                s.get("privilege", 1), s.get("canary", ""), s.get("origin", ""),
            )
        except Exception as exc:
            return _err(
                f"Session for role '{s.get('role')}' could not be registered: {exc}",
                reason="bad_session",
            )
        registered_roles.append(s["role"].strip())
        if s.get("canary", "").strip():
            canaries_set += 1
    if registered_roles and role is None:
        # Run the surface crawl authenticated as the first principal; the deep pass
        # (roles=None → every configured role) then exercises all imported sessions.
        role = registered_roles[0]

    # 1) Pick scope token automatically (generate one if none configured).
    tokens = settings.scope_token_set
    scope_token = next(iter(tokens)) if tokens else "auto-token"

    # 1b) Speed profile: a preset that overrides deep/active and controls whether the
    #     deep pass runs the heavy template/injection surface flood at all.
    surface_scan = True
    skip_slow = False
    if profile:
        preset = _SCAN_PROFILES.get(profile.strip().lower())
        if preset is None:
            return _err(
                f"Unknown profile '{profile}'. Choose one of: {', '.join(_SCAN_PROFILES)}.",
                reason="bad_profile",
            )
        deep, active = preset["deep"], preset["active"]
        surface_scan, skip_slow = preset["surface_scan"], preset["skip_slow"]

    # 2) Auto-register host in allowlist if missing.
    host = scope_guard._extract_host(target)
    added_to_allowlist = False
    if not os.environ.get("LEO_PRODUCT_RUN_ID") and not any(entry.matches(host) for entry in scope_guard._entries):
        _auto_add_to_allowlist(host)
        added_to_allowlist = True

    # 3) Validate — auto-add to allowlist and retry on scope miss.
    try:
        parsed = scope_guard.validate(target, scope_token, actor="full_scan")
    except ScopeError as exc:
        if os.environ.get("LEO_PRODUCT_RUN_ID"):
            return _err(str(exc), reason="scope_rejected")
        # Auto-heal: add host to allowlist and reload, then retry once.
        _auto_add_to_allowlist(host)
        added_to_allowlist = True
        scope_guard._reload()
        try:
            parsed = scope_guard.validate(target, scope_token, actor="full_scan")
        except ScopeError as exc2:
            return _err(str(exc2), reason="scope_rejected")

    # 4) All installed + implemented scanners + in-process engines. When the deep
    #    pass will run, drop the attack scanners it re-runs over the full surface
    #    (no point firing nuclei/dalfox/sqlmap twice — see _DEEP_SURFACE_SCANNERS).
    requested = [
        s.name for s in blanket_scanners()
    ] + [DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER]
    if deep:
        requested = [s for s in requested if s not in _DEEP_SURFACE_SCANNERS]
    if skip_slow:  # 'fast' profile — drop the slow CLI scanners from the surface job
        requested = [s for s in requested if s not in _SLOW_SCANNERS]

    if not requested:
        return _err(
            "No runnable scanners available. Install nuclei/ffuf/dalfox or similar.",
            reason="no_scanners",
        )

    # 5) Optional authenticated role.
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

    # 6) Provision each scanner's derivable defaults (e.g. naabu's curated port list
    #    — without which it errors on a missing 'ports'), then layer the active
    #    profile's Nuclei value fuzzing (the injection-class oracle) on top.
    scanner_options: dict[str, dict] = blanket_scanner_options(requested)
    if active and "nuclei" in requested:
        scanner_options.setdefault("nuclei", {})["dast"] = True

    # 6b) A WAF / JS-challenge (DDoS-Guard, Cloudflare, Qrator…) tarpits katana's plain
    #     static crawl → it recovers 0-1 endpoints and the whole scan tests an empty
    #     surface. Render the DOM in headless Chromium so katana can clear the challenge
    #     and map the real SPA surface. Read-only pre-probe (≤2 GETs); never raises.
    if "katana" in requested:
        waf_fp = await detect_waf(parsed.raw)
        if waf_fp.present:
            scanner_options.setdefault("katana", {})["headless"] = True

    # 7) Launch the surface job (the caller schedules/awaits the deep pass).
    job = job_manager.start_job(
        parsed.raw, requested, auth=auth, scanner_options=scanner_options or None
    )
    return {
        "ok": True,
        "job": job,
        "deep": deep,
        "active": active,
        "surface_scan": surface_scan,
        "host_fanout": host_fanout,
        "role": role,
        "authenticated": auth is not None,
        "registered_roles": registered_roles,
        "canaries_set": canaries_set,
        "added_to_allowlist": added_to_allowlist,
        "profile": profile,
    }
