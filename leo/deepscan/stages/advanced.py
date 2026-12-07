"""Deep-scan stage family: advanced.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.advanced import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional


from ...models import Finding
from ...log4shell import Log4ShellConfig, Log4ShellScanner

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.advanced")

__all__ = [
    '_stage_websocket',
    '_stage_deserialization',
    '_stage_log4shell',
    '_stage_stored_xss_crossrole',
    '_stage_attacker_brain',
]


async def _stage_websocket(job: "ScanJob", *, active: bool = False) -> tuple[list, dict]:
    """Detect the realtime/WebSocket surface (Pusher/Socket.IO/ActionCable/raw) from the JS.

    The realtime transport is invisible to the HTTP crawler — it is wired up in the shipped
    client. Statically flags a Pusher app key used with private/presence channels but no
    channel-authorization endpoint (a reference target C7). When ``active`` and the optional
    ``websockets`` dep is present, it additionally confirms with a live unauthenticated
    connect: Pusher gets its typed subscribe-and-check-ack probe; any other kind
    (raw/socketio/actioncable — Phase 3.3) gets a generic bare-connect probe where the
    server pushing data with no auth/subscribe step at all is equally decisive. Without
    the dep the live probe is cleanly skipped.
    """
    from ... import wsscan

    bodies = await _fetch_home_and_js(job.target)
    if not bodies:
        return [], {"ok": True, "skipped": "homepage unreachable", "findings": 0}
    endpoints = wsscan.detect(bodies)
    if not endpoints:
        return [], {"ok": True, "findings": 0, "endpoints": 0}

    findings = wsscan.findings(endpoints, job.target)
    probe_status: Optional[dict] = None
    if active:
        for ep in endpoints:
            if ep.kind == "pusher" and ep.private_channels and not ep.has_auth:
                probe_status = await wsscan.probe(ep)
                if probe_status.get("unauth_subscribed"):
                    findings.append(wsscan.confirmed_unauth_finding(
                        ep, job.target, probe_status.get("channel", "")))
                break
            if ep.kind in ("raw", "socketio", "actioncable") and ep.url and not ep.has_auth:
                probe_status = await wsscan.probe(ep)
                if probe_status.get("unauth_data_pushed"):
                    findings.append(wsscan.confirmed_unauth_generic_finding(
                        ep, job.target, probe_status.get("sample", "")))
                break
        # Deep active scan: probe common WS paths + all 5 attack probes
        # (unauth connect, CSRF origin, injection, sensitive data, upgrade bypass)
        if hasattr(wsscan, "scan_target"):
            extra = [ep.url for ep in endpoints if ep.url]
            active_findings = await wsscan.scan_target(job.target, extra_ws_urls=extra)
            existing_urls = {f.target for f in findings}
            for f in active_findings:
                if f.target not in existing_urls:
                    findings.append(f)
    return findings, {
        "ok": True, "findings": len(findings),
        "endpoints": len(endpoints),
        "kinds": sorted({e.kind for e in endpoints}),
        "probe": probe_status,
    }
async def _stage_deserialization(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """PHP/Java/Pickle/YAML deserialization vulnerability scanner (ACTIVE).

    Scans cookies, headers, and parameters for serialized object patterns (surface),
    then injects reflection/timing gadget probes to confirm exploitation (active).
    CRITICAL oracle: PHP echo canary reflected, Java/YAML timing delta > threshold.
    """
    from ...deserial import DeserialScanner

    # Convert endpoint_map object to the dict[url, meta] format deserial expects
    ep_dict: dict = {}
    for ep in getattr(endpoint_map, "endpoints", []):
        url = ep.examples[0] if ep.examples else None
        if url:
            ep_dict[url] = {
                "method": ep.method,
                "cookies": {},
                "headers": {},
                "params": {},
                "body": None,
            }

    if not ep_dict:
        return [], {"ok": True, "skipped": "no endpoints in map", "findings": 0}

    scanner = DeserialScanner()
    result = await scanner.scan(
        job_id=job.job_id,
        target=job.target,
        endpoint_map=ep_dict,
    )
    return result.findings, {
        "ok": True,
        "findings": len(result.findings),
        "endpoints_tested": result.endpoints_tested,
        "requests": result.requests,
    }
async def _stage_log4shell(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, oast_client: Optional[object],
) -> tuple[list, dict]:
    """JNDI-lookup injection (Log4Shell class) across common logged headers.

    No in-band oracle exists for this class — a vulnerable sink makes an outbound
    LDAP/DNS lookup with zero observable effect on the HTTP response — so it is
    entirely OAST-gated (ACTIVE; needs a collector).
    """
    if oast_client is None:
        return [], {"ok": True, "skipped": "no OAST collector configured", "findings": 0}
    endpoints: list[str] = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if not e.examples:
            continue
        url = e.examples[0]
        if url not in seen:
            seen.add(url)
            endpoints.append(url)
    if not endpoints:
        return [], {"ok": True, "skipped": "no endpoints in surface", "findings": 0}

    result = await Log4ShellScanner(role_manager, oast_client, Log4ShellConfig()).run(
        job.job_id, job.target, endpoints,
    )
    return list(result.findings), {
        "ok": True, "findings": len(result.findings), **result.stats,
    }
async def _stage_stored_xss_crossrole(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map,
    target_roles: list[str], oast_client: Optional[object],
) -> tuple[list, dict]:
    """Cross-role stored XSS: role A writes an XSS payload, role B's headless
    render executes it — proven by an out-of-band callback (ACTIVE write; needs
    an OAST collector + >=2 identities).

    Field/view targets are auto-suggested from the JS surface via the semantic
    tagger (Phase 3.2): it greps the shipped JS for dangerous DOM sinks
    (dangerouslySetInnerHTML/innerHTML=/v-html/document.write), matches each
    against a discovered write endpoint, and defaults ``views`` to privileged-
    looking GET routes. A wrong guess costs nothing — the OAST oracle only fires
    on a real cross-role callback — so this is safe to run unattended. An
    operator who knows the exact field/view still gets the more precise
    ``run_stored_xss_crossrole`` MCP tool.
    """
    if oast_client is None:
        return [], {"ok": True, "skipped": "no OAST collector configured", "findings": 0}
    if len(target_roles) < 2:
        return [], {"ok": True, "skipped": "need >=2 identities", "findings": 0}

    from ...stored_xss_crossrole import (
        LiveKatanaHeadlessRunner,
        StoredXssCrossRoleConfig,
        StoredXssCrossRoleScanner,
        detect_dangerous_sinks,
        suggest_targets,
    )

    js_bodies = await _fetch_home_and_js(job.target)
    sinks = detect_dangerous_sinks(js_bodies)
    fields, views = suggest_targets(sinks, endpoint_map)
    if not fields or not views:
        return [], {
            "ok": True,
            "skipped": "no auto-suggested targets (no dangerous DOM sinks or no "
                       "privileged-looking views on the JS surface) — pass "
                       "fields/views via run_stored_xss_crossrole",
            "findings": 0,
        }

    # Convention (matches graphql_bola): target_roles[0] writes, [1] views. With
    # same-privilege provisioned accounts this still catches cross-USER stored XSS
    # (user A steals user B's session); an explicit privileged viewer stays a
    # deliberate run_stored_xss_crossrole call.
    writer_role, viewer_role = target_roles[0], target_roles[1]
    cfg = StoredXssCrossRoleConfig(
        writer_role=writer_role, viewer_role=viewer_role,
        fields=fields, views=views, active=True, staging=True,
    )
    scanner = StoredXssCrossRoleScanner(
        role_manager, oast_client, LiveKatanaHeadlessRunner(), cfg,
    )
    result = await scanner.run(job.job_id, job.target)
    return list(result.findings), {
        "ok": True, "findings": len(result.findings), "auto_suggested": True,
        "writer_role": writer_role, "viewer_role": viewer_role,
        "fields": len(fields), "views": len(views),
        **(result.stats or {}),
    }
async def _stage_attacker_brain(job, endpoint_map, settings, early_findings):
    """L3 — formerly an LLM attacker-brain hunt loop. Removed when leo was made
    fully autonomous (no external model calls); the stage now always skips. The
    deterministic hunt/probe path (``server/tools/hunt.py``) covers hypothesis
    confirmation without a model."""
    return [], {"ok": True, "skipped": "attacker-brain removed (autonomous build)",
                "findings": 0}
