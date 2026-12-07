"""Explicit construction of Leo's single shared server runtime."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any

from ..access_control import AccessControlAgent
from ..auth import RoleManager
from ..bola import BolaAgent
from ..config import Settings, get_settings
from ..correlation import CorrelationEngine
from ..discovery import DISCOVERY_SCANNER, Crawler
from ..discovery.models import EndpointMap
from ..evasion import configure_from_settings as _configure_evasion
from ..exposure import EXPOSURE_SCANNER, ExposureChecker
from ..exposure.models import ExposureResult
from ..findings_gather import gather_for_correlation
from ..jsrecon import JSRECON_SCANNER, JsReconAnalyzer
from ..jsrecon.models import JsReconResult
from ..job_manager import JobManager
from ..learning import PatternStoreFile, ScanLearner
from ..paramminer import ParamMiner
from ..pipeline import BaselineStore, PipelineRunner
from ..scanners import scanner_names
from ..scope_guard import ScopeGuard
from ..verification import Verifier
from .tool_runtime import GuardedFastMCP
from .mcp_instructions import SERVER_INSTRUCTIONS

logger = logging.getLogger("leo.server.state")


@dataclass(frozen=True)
class EngineRuntime:
    settings: Any
    _configure_evasion: Any
    mcp: Any
    scope_guard: Any
    role_manager: Any
    _crawler: Any
    _discovery_runner: Any
    _jsrecon_analyzer: Any
    _jsrecon_runner: Any
    _exposure_checker: Any
    _exposure_runner: Any
    job_manager: Any
    _BACKGROUND_TASKS: Any
    access_control_agent: Any
    verifier: Any
    bola_agent: Any
    param_miner: Any
    baseline_store: Any
    correlation_engine: Any
    _available_scanners: Any
    _DEEP_SURFACE_SCANNERS: Any
    _SLOW_SCANNERS: Any
    _SCAN_PROFILES: Any
    _pattern_store: Any
    _scan_learner: Any
    _deep_summaries: Any
    _deep_in_progress: Any
    pipeline_runner: Any

_RUNTIME: EngineRuntime | None = None


def initialize_runtime(settings: Settings | None = None) -> EngineRuntime:
    """Build and return the process-wide runtime exactly once."""
    global _RUNTIME
    if _RUNTIME is None:
        _RUNTIME = _create_runtime(settings)
    return _RUNTIME


def _create_runtime(settings: Settings | None = None) -> EngineRuntime:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    settings = settings or get_settings()
    # Activate outbound evasion (proxy rotation / UA randomization) from settings so the MCP
    # scan path — like the CLI — can rotate through a WAF IP-ban instead of hammering from one
    # bannable IP. Honoured by the deep-scan clients wired for it (liveness, homepage/JS fetch,
    # origin probe). Set VULNSCAN_PROXY / VULNSCAN_PROXY_FILE / VULNSCAN_RANDOMIZE_UA to enable.
    _configure_evasion(settings)
    mcp = GuardedFastMCP(
        "vulnscan-orchestrator",
        tool_timeout=settings.mcp_tool_timeout,
        instructions=SERVER_INSTRUCTIONS,
    )
    scope_guard = ScopeGuard(settings)

    def _authorize_role_request(url: str, principal: str) -> None:
        scope_guard.validate(
            url, settings.scope_token, actor=f"auth:{principal}",
        )

    role_manager = RoleManager.from_yaml(
        settings.roles_file, default_ttl=settings.auth_default_ttl,
        authorize_request=_authorize_role_request,
    )
    # Endpoint discovery crawls as every configured role; expose it to the job
    # manager as a runner so it participates in the normal job lifecycle.
    def _authorize_discovery_request(url: str, principal: str) -> None:
        scope_guard.validate(
            url, settings.scope_token, actor=f"discovery:{principal}",
        )

    _crawler = Crawler(
        role_manager, settings.discovery_config(),
        authorize_request=_authorize_discovery_request,
    )
    async def _discovery_runner(job_id: str, target: str, timeout: int) -> EndpointMap:
        return await _crawler.crawl(job_id=job_id, base_url=target, timeout=timeout)
    async def _browser_runner(job_id: str, target: str, timeout: int) -> dict:
        # Import lazily: the MCP tool module is registered after this runtime is
        # installed. The browser uses the same job manager and scope guard.
        from .tools.headless import headless_crawl
        return await headless_crawl(
            target, job_id=job_id, max_pages=40, timeout=timeout,
            extract_tokens=False, proxy_mode="direct",
        )
    # JS-bundle recon: recovers a SPA's real API surface + leaked secrets.
    _jsrecon_analyzer = JsReconAnalyzer(settings.jsrecon_config())
    async def _jsrecon_runner(job_id: str, target: str, timeout: int) -> JsReconResult:
        def _allowed(url: str, context: dict[str, str]) -> bool:
            try:
                scope_guard.validate(
                    url, settings.scope_token,
                    actor=f"jsrecon:{context.get('role') or context.get('principal') or 'anonymous'}",
                )
                return True
            except Exception:
                return False

        return await _jsrecon_analyzer.analyze(
            job_id, target, timeout,
            continuation_queue=job_manager.continuation_queue(job_id),
            is_allowed=_allowed,
            artifact_loader=lambda ref: job_manager.load_recon_artifact(job_id, ref),
            artifact_saver=lambda ref, body: job_manager.save_recon_artifact(job_id, ref, body),
        )
    # Critical-exposure engine: admin panels / DB UIs / exposed config & secrets.
    _exposure_checker = ExposureChecker(settings.exposure_config())
    async def _exposure_runner(job_id: str, target: str, timeout: int) -> ExposureResult:
        return await _exposure_checker.run(job_id, target, timeout)
    job_manager = JobManager(
        settings,
        discovery_runner=_discovery_runner,
        jsrecon_runner=_jsrecon_runner,
        exposure_runner=_exposure_runner,
        browser_runner=_browser_runner,
    )
    # Strong references to fire-and-forget background tasks (the deep critical pass
    # that full_scan/quick_scan launch after returning the job_id). asyncio keeps
    # only a WEAK reference to a bare create_task() result, so without holding the
    # task here the garbage collector can reap the deep pass mid-run — the "deep_scan
    # silently produced 0 findings" failure seen on real engagements where 35+
    # detectors never got to execute. The done-callback drops the reference once the
    # task finishes so the set doesn't grow unbounded.
    _BACKGROUND_TASKS: set[asyncio.Task] = set()
    # The access-control agent replays requests across roles to find broken access
    # control. It reuses the same role sessions and the deterministic AI fallback.
    access_control_agent = AccessControlAgent(
        role_manager, settings.access_control_config(), ai=settings.access_control_ai()
    )
    # The verifier safely re-checks findings (read-only) to cut false positives.
    verifier = Verifier(role_manager, settings.verify_config())
    # BOLA agent: with ONE account, flags endpoints returning data the caller doesn't own.
    bola_agent = BolaAgent(role_manager, settings.bola_config())
    # Hidden-parameter discovery (id params are the usual IDOR lever).
    param_miner = ParamMiner(settings.paramminer_config())
    # CI/CD pipeline: baseline storage + a runner that ties the whole flow together.
    baseline_store = BaselineStore(settings.baseline_dir)
    # Asset values come from the allowlist so the correlation engine can weight by
    # business criticality.
    correlation_engine = CorrelationEngine(
        asset_values=scope_guard.asset_value_map(),
        ai_hook=settings.correlation_ai_hook(),  # None unless VULNSCAN_LLM_CORRELATION_ENABLED
    )
    # Scanner names the agent may request: subprocess scanners + in-process engines.
    _available_scanners = scanner_names() + [
        DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER,
    ]
    # Attack scanners the deep pass re-runs over the FULL discovered surface (with a
    # severity filter + WAF-aware tags). When ``deep`` is on, running them in the
    # homepage surface job too is pure duplicate work — and the homepage nuclei there
    # carried NO severity filter, so it flooded all ~6000 templates. Excluding them
    # from the surface job halves the heaviest cost and removes the unfiltered flood.
    # ``ffuf`` is included too: its directory brute-force is loud and, run in the
    # homepage job CONCURRENTLY with discovery/katana, it gets the scanner IP WAF-
    # banned before the high-value surface (authed re-crawl + cheap probes) is even
    # captured. The deep pass re-runs it LAST (after authz), so deferring it keeps the
    # initial job quiet-recon-only.
    _DEEP_SURFACE_SCANNERS = frozenset({"nuclei", "dalfox", "sqlmap", "ffuf"})
    # Slow CLI scanners excluded by the 'fast' profile / quick_scan (template-corpus
    # floods + injection fuzzers). The fast path leans on exposure + authz + takeover.
    _SLOW_SCANNERS = frozenset({"nuclei", "sqlmap", "dalfox", "ffuf", "schemathesis", "zap", "zap-full", "zap-api"})
    # Speed presets for full_scan(profile=...). Each maps to (deep, active, surface_scan,
    # skip_slow):
    #   fast     — no template/injection flood; exposure + authz + takeover criticals only
    #              (admin/DB-panel access, BOLA/IDOR, subdomain takeover) — fastest crit pass.
    #   balanced — deep authz + WAF-aware nuclei (severity-filtered, no -dast flood).
    #   deep     — everything: active -dast/sqlmap/dalfox + default-credential probe.
    _SCAN_PROFILES: dict[str, dict] = {
        "fast":     {"deep": True, "active": True, "surface_scan": False, "skip_slow": True},
        "balanced": {"deep": True, "active": True, "surface_scan": True, "skip_slow": False},
        "deep":     {"deep": True, "active": True, "surface_scan": True, "skip_slow": False},
        # Ultra shares deep's surface setup; the difference is the deep pass runs
        # through the multi-pass ULTRA harness (run_ultra_scan) instead of a single
        # deep_scan. Routed by name in ultra_scan(), not by these flags.
        "ultra":    {"deep": True, "active": True, "surface_scan": True, "skip_slow": False},
    }
    # Adaptive learning loop: ingests confirmed findings after each scan.
    _pattern_store = PatternStoreFile(settings.learning_db)
    _scan_learner = ScanLearner(_pattern_store)
    # Last deep-scan summary per job (the findings themselves live on the job;
    # this just lets get_scan_status surface the critical/high tally at a glance).
    _deep_summaries: dict[str, dict] = {}
    # Jobs whose surface scan is done but whose background deep critical pass is still
    # running. get_scan_status reads this so a poll landing in that window reports the crit
    # pass as in-flight instead of "done with nothing" — the surface job leaves the RUNNING
    # state ~40s before the deep pass (where BOLA / authz / admin / datastore crits come
    # from) finishes. Marked at the top of _deep_after_job, cleared in its finally.
    _deep_in_progress: set[str] = set()
    # The pipeline runner reuses every component wired above (constructed here so the
    # gather helper and correlation engine already exist).
    pipeline_runner = PipelineRunner(
        scope_guard=scope_guard,
        job_manager=job_manager,
        role_manager=role_manager,
        access_control_agent=access_control_agent,
        verifier=verifier,
        correlation_engine=correlation_engine,
        baseline_store=baseline_store,
        gather_fn=gather_for_correlation,
        config=settings.pipeline_config(),
        settings=settings,
    )

    return EngineRuntime(
        settings=settings,
        _configure_evasion=_configure_evasion,
        mcp=mcp,
        scope_guard=scope_guard,
        role_manager=role_manager,
        _crawler=_crawler,
        _discovery_runner=_discovery_runner,
        _jsrecon_analyzer=_jsrecon_analyzer,
        _jsrecon_runner=_jsrecon_runner,
        _exposure_checker=_exposure_checker,
        _exposure_runner=_exposure_runner,
        job_manager=job_manager,
        _BACKGROUND_TASKS=_BACKGROUND_TASKS,
        access_control_agent=access_control_agent,
        verifier=verifier,
        bola_agent=bola_agent,
        param_miner=param_miner,
        baseline_store=baseline_store,
        correlation_engine=correlation_engine,
        _available_scanners=_available_scanners,
        _DEEP_SURFACE_SCANNERS=_DEEP_SURFACE_SCANNERS,
        _SLOW_SCANNERS=_SLOW_SCANNERS,
        _SCAN_PROFILES=_SCAN_PROFILES,
        _pattern_store=_pattern_store,
        _scan_learner=_scan_learner,
        _deep_summaries=_deep_summaries,
        _deep_in_progress=_deep_in_progress,
        pipeline_runner=pipeline_runner,
    )
