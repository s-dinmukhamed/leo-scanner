"""Deep-scan orchestrator.

The surface scanners (nuclei/ffuf/dalfox/...) run inside the normal job and catch
CVEs, misconfigs and reflected injection. But the bugs that score *critical* on a
real engagement — broken object-level/​function-level authorization (BOLA/IDOR/​BFLA),
SSRF→cloud-metadata credential theft, application-wide CSRF, GraphQL cross-principal
object access — live in dedicated in-process detectors that historically had to be
invoked one MCP tool at a time, by hand, against an already-discovered surface.

This module chains those detectors into a single pass over a finished job's combined
attack surface, so ``full_scan`` (or the ``deep_scan`` tool) reaches the authenticated,
business-logic surface automatically. Each detector's findings are appended to the job
as a :class:`ScannerResult` — the exact pattern ``run_graphql_bola`` already uses — so
correlation, verification and the report pick them up with no extra wiring.

Every detector is isolated: one failing (auth error, no surface, timeout) is recorded
and the chain continues. The orchestrator never raises.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Callable, Optional


from ..models import ScannerResult, ScannerStatus
from ..surface import combined_endpoint_map
from ..subdomain_recon import _all_hosts_from_job  # noqa: F401  — re-exported via deepscan
from ..correlation_ai.platform_fingerprint import apply_to_job as _apply_platform_fp
from .orchestration.preparation import prepare_deep_scan
from .orchestration.identities import resolve_identities
from .orchestration.contracts import IdentityBindings
from .orchestration.bindings import (
    SURFACE_BINDINGS, EXECUTION_BINDINGS, COVERAGE_BINDINGS, snapshot_bindings,
)
from .constants import _OAST_GATED_STAGES
from .findings import _behind_login_no_session_finding, _behind_login_untested_finding
from .helpers import (
    _auto_provision, _authed_recrawl, _replace_results,
    _validate_role_dns, _validate_role_login,
)
from .stages.credential_pii import _stage_secret_chain

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ..access_control import AccessControlAgent
    from ..bola import BolaAgent
    from ..config import Settings
    from ..auth import RoleManager
    from ..job_manager import JobManager
    from ..models import ScanJob

logger = logging.getLogger("leo.deepscan")

#: Public names exported by the ``leo.deepscan`` package facade via ``import *``.
#: Underscore helpers/stages that external callers still import are re-exported
#: explicitly in ``deepscan/__init__.py`` (they never travel through ``*``).
__all__ = ["run_deep_scan", "oast_blind_classes"]

from .constants import *  # noqa: F401,F403  — carved-out constants (C2)
from .findings import *  # noqa: F401,F403  — carved-out Finding builders (C3)
from .helpers import *  # noqa: F401,F403  — carved-out shared helpers (C5)
from .stages.jwt_auth import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.headers_misc import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.auth_flow import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.advanced import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.idor_bola import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.service_exposure import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.credential_pii import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.write_upload import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.injection import *  # noqa: F401,F403  — stage family (C6-C14)
from .stages.data_leak_probes import *  # noqa: F401,F403  — S1/S2/S5 authed data-leak probes
from .stages.escalation_stage import *  # noqa: F401,F403  — post-confirm escalation engine
from .stages._reconstructed import *  # noqa: F401,F403  — rebrand-lost stage symbols (stubs)































def _summarize_oracle_hits(hits: list[dict]) -> dict[str, int]:
    """Group universal-oracle hits by kind → count. For stage-summary reporting."""
    out: dict[str, int] = {}
    for h in hits:
        k = str(h.get("kind") or "unknown").split(":", 1)[0]
        out[k] = out.get(k, 0) + 1
    return out


def _collect_attacker_own_ids(role_manager) -> list[str]:
    """Every registered principal's own canary tokens (email/username/planted nonce).

    Passed as ``own_ids`` to :func:`deepscan.id_pool.pool_add` so a principal's own
    id echoed in their own response body doesn't feed back into the pool as a
    foreign target — a self-echo isn't cross-user capability.
    """
    ids: list[str] = []
    canaries = getattr(role_manager, "canaries", None)
    if callable(canaries):
        try:
            for _principal, markers in (canaries() or {}).items():
                for m in markers or []:
                    if m:
                        ids.append(str(m))
        except Exception:  # noqa: BLE001 — own-id collection is best-effort
            logger.debug("own-id collection failed", exc_info=True)
    return ids


def oast_blind_classes(stages: dict) -> list[str]:
    """Which OAST-gated takeover stages skipped for lack of a collector.

    Pure oracle (unit-tested): returns the stage names that ran in the active pass
    and skipped *specifically* because no OAST collector was configured (their skip
    reason names OAST). Empty when a collector was present, the scan was passive (the
    stages never ran), or a stage skipped for another reason (no endpoint, <2 roles).
    The verdict uses this so a scan that could not test stored-XSS-cross-role /
    reset-poisoning never reports FULL_COVERAGE — the silent blind spot S1 closes.
    """
    blind: list[str] = []
    for name in _OAST_GATED_STAGES:
        st = stages.get(name)
        if isinstance(st, dict) and "OAST" in str(st.get("skipped") or ""):
            blind.append(name)
    return blind






















# ---------------------------------------------------------------------------
# P0-A: object-URL surface seeding (CALIBRATION.md BUG-1)
# ---------------------------------------------------------------------------
# The object-level authz detectors (access_control / bola / idor_sweep) only ever
# probe a templated endpoint's first concrete example. On an API/SPA that example
# is a generic placeholder (`/users/v1/1`, which 404s) — never the two provisioned
# identities' real object URLs — so the canary cross-user oracle has no victim to
# read and the whole BOLA/IDOR class goes dark. This stage fixes the SURFACE: for
# each authenticated identity it learns that identity's real id(s) (from its
# profile/me endpoint, its JWT claims, and its registered canary), then seeds the
# concrete owned-object URLs (`/users/v1/<real-username>`, `/rest/basket/<id>`, any
# `_url`-typed field) as first-class GET endpoints BEFORE the authz stages run.
# With ≥2 identities seeded, every identity's object becomes a victim the peer can
# be made to read — turning the placeholder probe into a real cross-user probe.





































































































































































































































































































































































# --------------------------------------------------------------------------- #
# L4/L5/L3 deep-hunt stages — function-level authz, owner-field-less BOLA, and the
# LLM attacker-brain loop, wired into run_deep_scan via _run_stage (see below).
# Each returns (findings, summary) like every other stage and NEVER raises here
# (the orchestrator's _run_stage isolates failures); role-count guards run FIRST so
# a role-less / single-role job (and the fake-driven tests) skip before any config
# or network access.
# --------------------------------------------------------------------------- #







async def run_deep_scan(
    *,
    job: "ScanJob",
    job_manager: "JobManager",
    role_manager: "RoleManager",
    access_control_agent: "AccessControlAgent",
    bola_agent: "BolaAgent",
    settings: "Settings",
    roles: Optional[list[str]] = None,
    active: bool = False,
    auto_provision: bool = False,
    provisioner: Optional[object] = None,
    oast_client: Optional[object] = None,
    surface_scan: bool = True,
    host_fanout: bool = True,
    on_progress: Optional[Callable[[dict], None]] = None,
) -> dict:
    """Run every critical detector over ``job``'s discovered surface.

    Two kinds of critical, both stored on the job (access-control via its report, the
    rest as ScannerResults) so the existing correlate/verify/report path surfaces them:

    * **Surface criticals (no auth, no IDOR)** — template + injection scanners over the
      *whole* discovered surface, not just the homepage: Nuclei templates fire on every
      path (CVEs, exposed admin panels, default creds, takeovers); with ``active`` it adds
      value fuzzing (SQLi/XSS/SSTI/cmd-injection via ``-dast``) and Dalfox verified XSS.
    * **Authz/business-logic criticals** — broken access control across roles, single-account
      BOLA, SSRF→cloud-metadata, application-wide CSRF, JWT forgeability (alg=none /
      crackable HMAC secret = auth bypass), OAuth/OIDC account-takeover posture, and
      cross-principal GraphQL BOLA over an ingested schema. With ``active`` it adds the
      write/probe-class detectors: mass-assignment privilege escalation and (with an OAST
      collector) Host-header password-reset poisoning.

    Each stage is isolated: one failing (missing binary, auth error, timeout) is recorded
    and the chain continues. The orchestrator never raises.

    Args:
        job: a finished (or at least surface-ready) :class:`ScanJob`.
        roles: roles to drive the per-role detectors with. Defaults to every
            configured role; falls back to anonymous-only probes when there are none.
        active: enable payload-sending scanners (Nuclei ``-dast`` + Dalfox over the
            parameterized surface; mass-assignment writes; reset-poisoning probes). Off by
            default (passive/read-only detectors only) — only turn it on where active
            testing is authorized.
        oast_client: optional out-of-band collector; required for the reset-poison stage
            to confirm a takeover (skipped honestly when absent).
        on_progress: optional callback invoked after each stage completes with a partial
            summary snapshot (``{"partial": True, "stages": ..., "severity": ..., ...}``).
            The CLI uses this to checkpoint the job + partial deep-summary to disk after
            every stage, so a scan killed mid-run (WAF tarpit timeout, detached worker
            reaped, Ctrl-C) still leaves every completed stage's findings on disk instead
            of losing the entire deep pass. Must not raise — exceptions are swallowed.

    Returns:
        A summary dict: per-stage status, total deep findings, and a severity tally
        (so the caller can see at a glance whether any criticals were found).
    """
    context, early_return = prepare_deep_scan(
        job=job, job_manager=job_manager, role_manager=role_manager, settings=settings,
        on_progress=on_progress, combined_endpoint_map=combined_endpoint_map,
        collect_attacker_own_ids=_collect_attacker_own_ids,
        apply_platform_fp=_apply_platform_fp,
    )
    if early_return is not None:
        return early_return
    assert context is not None
    identity = await resolve_identities(
        context=context, roles=roles, active=active, auto_provision=auto_provision,
        provisioner=provisioner, dependencies=IdentityBindings(
            logger=logger,
            validate_role_dns=_validate_role_dns,
            validate_role_login=_validate_role_login,
            auto_provision=_auto_provision,
            stage_secret_chain=_stage_secret_chain,
            authed_recrawl=_authed_recrawl,
            behind_login_untested_finding=_behind_login_untested_finding,
            behind_login_no_session_finding=_behind_login_no_session_finding,
            replace_results=_replace_results,
            scanner_result=ScannerResult,
            scanner_status=ScannerStatus,
            combined_endpoint_map=combined_endpoint_map,
        ),
    )
    context.endpoint_map = identity.endpoint_map

    from .orchestration.surface import expand_surface

    surface = await expand_surface(
        context=context, target_roles=identity.target_roles, active=active,
        surface_scan=surface_scan,
        dependencies=snapshot_bindings(globals(), SURFACE_BINDINGS),
    )
    waf_fp = surface.waf_fp

    from .orchestration.execution import execute_detectors

    execution = await execute_detectors(
        context=context, target_roles=identity.target_roles, active=active,
        oast_client=oast_client, host_fanout=host_fanout,
        access_control_agent=access_control_agent, bola_agent=bola_agent,
        surface=surface,
        dependencies=snapshot_bindings(globals(), EXECUTION_BINDINGS),
    )
    early_ban_warning = execution.early_ban_warning
    _persist = execution.persist

    from .orchestration.coverage import finalize_coverage

    return await finalize_coverage(
        context=context, target_roles=identity.target_roles,
        provision_summary=identity.provision_summary,
        broken_roles=identity.broken_roles, oast_client=oast_client,
        early_ban_warning=early_ban_warning, waf_fp=waf_fp, persist=_persist,
        dependencies=snapshot_bindings(globals(), COVERAGE_BINDINGS),
    )
