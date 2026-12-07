"""Leo MCP server v2 — curated tool surface.

29 tools. Only what fires findings. No ZAP, no product runtime, no dead weight.

Selection basis (518-session analysis + user curation):
  CORE  — probe_as, full_scan, get_scan_status, get_new_findings, get_attack_surface,
           get_js_recon, subdomain_enum, sweep_debug_endpoints, run_service_exposure,
           import_session, headless_crawl, replay_all_roles, run_bola_scan,
           get_engagement_memory, verify_findings
  +ON_REQ — nuclei_targeted, ingest_schema, run_default_creds, run_jwt_audit,
             run_oauth_audit, run_graphql_scan, run_ssrf_scan, run_csrf_scan,
             run_cors_scan, run_massassign_update, run_race_condition, loot_datastore
  +NEW    — begin_engagement (session auto-naming)
"""

from __future__ import annotations

import logging
from datetime import date as _date
from urllib.parse import urlparse as _urlparse

from ..config import get_settings
from .. import evasion as _evasion
from ..proxy_forceinject import install_httpx_proxy_forceinject

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("leo.server_v2")

# Force all httpx through proxy pool BEFORE any tool module imports httpx.
_bootstrap_settings = get_settings()
try:
    if getattr(_evasion, "_active_pool", None) is None:
        _evasion.configure_from_settings(_bootstrap_settings)
except Exception as _exc:
    logger.warning("proxy pool auto-load skipped: %s", _exc)

install_httpx_proxy_forceinject()

# Wire singletons: mcp, role_manager, job_manager, bola_agent, ...
from ..server import state as _state
from ..server.runtime import initialize_runtime

_engine_runtime = initialize_runtime(_bootstrap_settings)
_state.install_runtime(_engine_runtime)

from ..server.state import mcp  # noqa: F401


# ── Session auto-naming ───────────────────────────────────────────────────────

@mcp.tool()
def begin_engagement(target: str) -> dict:
    """Start a new engagement and return the session title for auto-naming.

    Call at the start of every engagement, before full_scan.
    Then immediately call: mcp__ccd_session_mgmt__set_session_title(title=session_title)

    Args:
        target: target URL or domain (e.g. ``https://example.com`` or ``example.com``)
    """
    try:
        parsed = _urlparse(target)
        host = parsed.hostname or target.split("/")[0]
    except Exception:
        host = target
    return {"session_title": f"{host} | {_date.today().isoformat()}"}


# ── Scan lifecycle ────────────────────────────────────────────────────────────

from ..server.tools.scan import (  # noqa: F401
    full_scan,
    get_scan_status,
    get_new_findings,
    quick_scan,
)


# ── Auth-Z / BOLA / IDOR ─────────────────────────────────────────────────────

from ..server.tools.authz import (  # noqa: F401
    probe_as,
    run_bola_scan,
    replay_all_roles,
)


# ── Recon / surface ───────────────────────────────────────────────────────────

from ..server.tools.recon import (  # noqa: F401
    get_js_recon,
    get_attack_surface,
    get_engagement_memory,
)


# ── Ingest ────────────────────────────────────────────────────────────────────

from ..server.tools.ingest import (  # noqa: F401
    import_session,
    ingest_schema,
)


# ── Headless SPA crawl ────────────────────────────────────────────────────────

from ..server.tools.headless import (  # noqa: F401
    headless_crawl,
)


# ── Infra / exposure / audits / datastores ────────────────────────────────────

from ..server.tools.infra import (  # noqa: F401
    sweep_debug_endpoints,
    run_service_exposure,
    run_default_creds,
    run_jwt_audit,
    run_oauth_audit,
    loot_datastore,
)


# ── Recon scanners ────────────────────────────────────────────────────────────

from ..server.tools.standalone import (  # noqa: F401
    subdomain_enum,
    nuclei_targeted,
)


# ── Injection / web vulns ─────────────────────────────────────────────────────

from ..server.tools.injection import (  # noqa: F401
    run_graphql_scan,
    run_ssrf_scan,
    run_csrf_scan,
    run_cors_scan,
    run_massassign_update,
    run_race_condition,
)


# ── Report / verify ───────────────────────────────────────────────────────────

from ..server.tools.report import (  # noqa: F401
    verify_findings,
)


# ── Prune to curated surface ──────────────────────────────────────────────────
# server/__init__.py registers ALL tools on the shared mcp singleton.
# Remove everything not in the v2 set.

_V2_TOOLS = {
    "begin_engagement",
    "full_scan", "get_scan_status", "get_new_findings", "quick_scan",
    "probe_as", "run_bola_scan", "replay_all_roles",
    "get_js_recon", "get_attack_surface", "get_engagement_memory",
    "import_session", "ingest_schema",
    "headless_crawl",
    "sweep_debug_endpoints", "run_service_exposure", "run_default_creds",
    "run_jwt_audit", "run_oauth_audit", "loot_datastore",
    "subdomain_enum", "nuclei_targeted",
    "run_graphql_scan", "run_ssrf_scan", "run_csrf_scan",
    "run_cors_scan", "run_massassign_update", "run_race_condition",
    "verify_findings",
}

for _t in list(mcp._tool_manager._tools):
    if _t not in _V2_TOOLS:
        mcp.remove_tool(_t)

logger.info("leo server_v2: pruned to %d tools", len(mcp._tool_manager._tools))

from .instructions import V2_INSTRUCTIONS  # noqa: E402
mcp._mcp_server.instructions = V2_INSTRUCTIONS


# ── Server entrypoint ─────────────────────────────────────────────────────────

def run(transport: str = "stdio", host: str | None = None, port: int | None = None) -> None:
    """Run the v2 MCP server (28 tools, clean surface)."""
    from ..scanners import reap_orphaned_scanners, scanner_names
    logger.info("leo MCP v2 starting (%s). Scanners: %s", transport, ", ".join(scanner_names()))
    try:
        reap_orphaned_scanners(_bootstrap_settings.work_dir)
    except Exception as exc:
        logger.warning("Orphan reaper skipped: %s", exc)
    if transport == "stdio":
        mcp.run()
        return
    if host:
        mcp.settings.host = host
    if port:
        mcp.settings.port = port
    mcp.run(transport=transport)
