"""MCP server layer.

Registers the six MCP tools and wires together the scope guard, job manager,
correlation engine and reporting. Built on :class:`mcp.server.fastmcp.FastMCP`.
"""

from __future__ import annotations

import logging


from ..config import get_settings
from ..scanners import reap_orphaned_scanners, scanner_names

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("leo.server")

# Force every httpx client through the operator ProxyPool BEFORE any tool module
# imports httpx.AsyncClient — otherwise ~110 raw-httpx callsites (deepscan
# stages, hunt tools, cve_scan, provisioner, ...) bypass the pool and expose
# the VPS's public IP. Also warms the pool from /etc/leo/proxies.txt when
# nothing has called configure() yet (MCP server never runs CLI init).
from .. import evasion as _evasion  # noqa: E402
from ..proxy_forceinject import install_httpx_proxy_forceinject  # noqa: E402

_bootstrap_settings = get_settings()
try:
    if getattr(_evasion, "_active_pool", None) is None:
        _evasion.configure_from_settings(_bootstrap_settings)
except Exception as _exc:  # never block startup
    logger.warning("proxy pool auto-load skipped: %s", _exc)

install_httpx_proxy_forceinject()

# Build dependencies explicitly after the HTTP proxy hook is active and before
# importing tool modules that register on the shared MCP instance.
from . import state as _state  # noqa: E402
from .runtime import initialize_runtime  # noqa: E402

_engine_runtime = initialize_runtime(_bootstrap_settings)
_state.install_runtime(_engine_runtime)

from .state import *  # noqa: F401,F403  — mcp + singletons + shared state (S2)
from .helpers import *  # noqa: F401,F403  — shared helpers (S3)
from .scan_runner import *  # noqa: F401,F403  — deep/ultra scan runners (S3)
from .tools.ui import *  # noqa: F401,F403  — web UI routes (S13)
from .tools.report import *  # noqa: F401,F403  — verify/correlate/report tools (S12)
from .tools.manual import *  # noqa: F401,F403  — manual request tools (S11)
from .tools.hunt import *  # noqa: F401,F403  — hunt/model/chain tools (S10)
from .tools.ingest import *  # noqa: F401,F403  — session/schema ingest tools (S9)
from .tools.infra import *  # noqa: F401,F403  — infra/exposure/audit tools (S8)
from .tools.injection import *  # noqa: F401,F403  — injection/web-vuln tools (S7)
from .tools.authz import *  # noqa: F401,F403  — authz/BOLA tools (S6)
from .tools.recon import *  # noqa: F401,F403  — recon/coverage tools (S5)
from .tools.scan import *  # noqa: F401,F403  — scan-lifecycle tools (S4)
from .tools.standalone import *  # noqa: F401,F403  — standalone scanner tools (S15)
from .tools.smuggling import *  # noqa: F401,F403  — HTTP smuggling + cache poisoning tools (S16)
from .tools.bruteforce import *  # noqa: F401,F403  — hydra login bruteforce (S17)
from .tools.headless import *  # noqa: F401,F403  — Playwright headless SPA crawl (S18)
from .tools import product  # noqa: F401 — private, token-bound local product runtime
from .tools.zap_proxy import *  # noqa: F401,F403  — ZAP proxy/daemon tools (S14)

# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------






















































# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------
















































































































# ---------------------------------------------------------------------------
# Hacker tools — active probing, no scan job required
# ---------------------------------------------------------------------------















# ---------------------------------------------------------------------------
# hunt_hypothesis — the disciplined, model-grounded hunt action
# ---------------------------------------------------------------------------
#
# The catalog is the floor, not the ceiling. Every other tool fires a stored artifact→check
# (that is coverage — run them all, freely). This one is the HUNT: the operator supplies a bet
# DERIVED from a model of THIS target's value flow, the tool synthesizes the one experiment that
# confirms or kills it, and files a finding only when the confirm oracle fires and the negative
# control does not. It refuses, at the door, any bet a fingerprint alone could have produced —
# that is floor work. This is the substrate that stops the hunt from collapsing into the catalog:
# a fingerprint-keyed "hypothesis" cannot be laundered into a hunt finding through it.
#
# The discriminator (`_is_floor_bet`, imported at top from `hunt_discipline`) is shared with
# the headless attacker-brain generator — one enforced boundary, no drift between the paths.










# ---------------------------------------------------------------------------
# Web UI  (GET /ui  +  /ui/api/*)
# ---------------------------------------------------------------------------

















def run(transport: str = "stdio", host: str | None = None, port: int | None = None) -> None:
    """Run the MCP server.

    ``transport='stdio'`` (default) is the local transport Claude Code launches.
    ``'streamable-http'`` / ``'sse'`` serve over HTTP on ``host``:``port`` so the
    server can be added as a remote *connector* in the Claude desktop/web app
    (paste ``http://<host>:<port>/mcp`` or ``/sse``). Bind to loopback (the default)
    unless you intend to expose it.
    """
    logger.info(
        "Starting vulnscan-orchestrator MCP server (%s). Scanners: %s",
        transport, ", ".join(scanner_names()),
    )
    # Reap scanner subprocesses orphaned by a previous server (window closed /
    # restart): they keep burning CPU against the same WAF'd targets for an hour
    # and never get read. Only PPID-1 orphans referencing our run dir match, so a
    # live scan in another Claude window is never touched.
    try:
        reap_orphaned_scanners(get_settings().work_dir)
    except Exception as exc:  # never let cleanup block startup
        logger.warning("Orphan reaper skipped: %s", exc)
    if transport == "stdio":
        mcp.run()
        return
    if host:
        mcp.settings.host = host
    if port:
        mcp.settings.port = port
    mcp.run(transport=transport)
