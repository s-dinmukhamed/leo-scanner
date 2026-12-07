"""leo CLI — replaces the MCP server layer.

Every command prints JSON to stdout and logs progress to stderr.
Exit code 0 = ok, 1 = error / scan gate failed.

Usage:
    leo scan <target> [--headless] [--katana-depth N] [--role ROLE] [--proxy URL] [--randomize-ua]
    leo quick <target> [--headless] [--proxy URL] [--randomize-ua]
    leo import-session <role> [--cookie "..."] [--authorization "..."] [--origin URL] [--canary "..."]
    leo deep <job_id>
    leo status [job_id]
    leo results <job_id>
    leo report [job_id] [--format md|json|html]
    leo access-control <job_id>
    leo bola <job_id> [--role ROLE]
    leo ssrf <job_id> [--role ROLE]
    leo cors <job_id>
    leo csrf <job_id>
    leo jwt <job_id>
    leo oauth <job_id>
    leo tls [job_id] [--url URL]
    leo webinject <job_id> --staging
    leo takeover [job_id] [--url URL]
    leo default-creds <job_id> --staging
    leo massassign <job_id> [--role ROLE] [--update-url URL --profile-url URL] --staging
    leo graphql <job_id> [--endpoint URL] [--role ROLE] [--staging]
    leo param-discover <job_id> [--role ROLE]
    leo service-exposure <job_id>
    leo ratelimit [job_id] [--url URL] [--attempts N] --staging
    leo security-headers [job_id] [--url URL]
    leo admin-discovery [job_id] [--url URL]
    leo webhook-audit <job_id> --staging
    leo user-enum [job_id] [--url URL]
    leo verify <job_id>
    leo correlate <job_id>
    leo ingest-schema <job_id> --url URL | --file FILE | --text TEXT
    leo endpoint-map <job_id>
    leo js-recon <job_id>
    leo codescan <path>
    leo projects
    leo scanners
    leo sessions
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from . import job_store as _job_store

if TYPE_CHECKING:
    pass

logger = logging.getLogger("leo.cli")
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stderr,
)


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

from .cli_output import err_out as _err_out, out as _out, progress as _progress


# ---------------------------------------------------------------------------
# Persistence: jobs
# ---------------------------------------------------------------------------

_JOB_FILE = _job_store.JOB_FILE
_ENDPOINT_MAP_FILE = _job_store.ENDPOINT_MAP_FILE
_JS_RECON_FILE = _job_store.JS_RECON_FILE
_DEEP_SUMMARY_FILE = "deep_summary.json"
_SESSIONS_FILE = "sessions.yaml"


def _job_dir(work_dir: Path, job_id: str) -> Path:
    return _job_store.job_dir(work_dir, job_id)


def _save_job(work_dir: Path, job) -> None:
    _job_store.write_model_json(_job_dir(work_dir, job.job_id) / _JOB_FILE, job)


def _save_endpoint_map(work_dir: Path, job_id: str, em) -> None:
    if em is None:
        return
    _job_store.write_model_json(_job_dir(work_dir, job_id) / _ENDPOINT_MAP_FILE, em)


def _save_js_recon(work_dir: Path, job_id: str, rec) -> None:
    if rec is None:
        return
    _job_store.write_model_json(_job_dir(work_dir, job_id) / _JS_RECON_FILE, rec)


def _save_deep_summary(work_dir: Path, job_id: str, summary: dict) -> None:
    d = _job_dir(work_dir, job_id)
    d.mkdir(parents=True, exist_ok=True)
    (d / _DEEP_SUMMARY_FILE).write_text(json.dumps(summary, indent=2, default=str))


def _load_job(work_dir: Path, job_id: str):
    from .models import ScanJob
    return _job_store.load_model_json(_job_dir(work_dir, job_id) / _JOB_FILE, ScanJob)


def _load_endpoint_map(work_dir: Path, job_id: str):
    from .discovery.models import EndpointMap
    return _job_store.load_model_json(
        _job_dir(work_dir, job_id) / _ENDPOINT_MAP_FILE, EndpointMap
    )


def _load_js_recon(work_dir: Path, job_id: str):
    from .jsrecon.models import JsReconResult
    return _job_store.load_model_json(
        _job_dir(work_dir, job_id) / _JS_RECON_FILE, JsReconResult
    )


def _load_deep_summary(work_dir: Path, job_id: str) -> dict | None:
    p = _job_dir(work_dir, job_id) / _DEEP_SUMMARY_FILE
    if not p.exists():
        return None
    return json.loads(p.read_text())


def _list_jobs(work_dir: Path) -> list:
    return _job_store.list_jobs(work_dir)


def _latest_job_id(work_dir: Path) -> str | None:
    return _job_store.latest_job_id(work_dir)


# ---------------------------------------------------------------------------
# Persistence: sessions
# ---------------------------------------------------------------------------

def _sessions_path(work_dir: Path) -> Path:
    return work_dir / _SESSIONS_FILE


def _save_session(work_dir: Path, role: str, cookie: str, authorization: str,
                  canary: str, privilege: int, origin: str = "") -> None:
    path = _sessions_path(work_dir)
    data: dict = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text()) or {}
        data = loaded.get("sessions", {}) or {}
    data[role] = {
        "cookie": cookie,
        "authorization": authorization,
        "canary": canary,
        "privilege": privilege,
        "origin": origin,
        "imported_at": datetime.now(timezone.utc).isoformat(),
    }
    work_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.dump({"sessions": data}, allow_unicode=True))


def _load_sessions_into(work_dir: Path, role_manager) -> list[str]:
    path = _sessions_path(work_dir)
    if not path.exists():
        return []
    loaded = yaml.safe_load(path.read_text()) or {}
    sessions = loaded.get("sessions", {}) or {}
    registered = []
    for role, s in sessions.items():
        try:
            cookie = s.get("cookie") or ""
            auth = s.get("authorization") or ""
            headers = {"Authorization": auth} if auth else {}
            role_manager.import_session(
                role,
                cookie=cookie or None,
                headers=headers,
                privilege=int(s.get("privilege", 1)),
                canary=s.get("canary") or None,
                origin=s.get("origin") or None,
            )
            registered.append(role)
        except Exception as exc:
            _progress(f"Warning: could not restore session '{role}': {exc}")
    return registered


# ---------------------------------------------------------------------------
# Context: wire up all components once per CLI invocation
# ---------------------------------------------------------------------------

class _Ctx:
    __slots__ = (
        "settings", "scope_guard", "role_manager", "job_manager",
        "access_control_agent", "bola_agent", "verifier",
        "correlation_engine", "work_dir",
    )


def _build_ctx(*, proxy: str = "", proxy_file: str = "", randomize_ua: bool = False) -> _Ctx:
    from .access_control import AccessControlAgent
    from .auth import RoleManager
    from .bola import BolaAgent
    from .config import get_settings
    from .correlation import CorrelationEngine
    from .discovery.models import EndpointMap
    from .exposure.models import ExposureResult
    from .jsrecon.models import JsReconResult
    from .job_manager import JobManager
    from .scope_guard import ScopeGuard
    from .verification import Verifier

    settings = get_settings()
    work_dir = settings.work_dir
    work_dir.mkdir(parents=True, exist_ok=True)

    scope_guard = ScopeGuard(settings)

    def _authorize_role_request(url: str, principal: str) -> None:
        scope_guard.validate(
            url, settings.scope_token, actor=f"auth:{principal}",
        )

    # Build evasion-aware HTTP client if proxy or UA randomization is configured.
    from .evasion import ProxyPool, build_evasion_client, configure as configure_evasion

    proxy_pool: ProxyPool | None = None
    _pf = Path(proxy_file) if proxy_file else settings.proxy_file
    _px = proxy or settings.proxy
    _ua = randomize_ua or settings.randomize_ua
    if _pf and _pf.exists():
        proxy_pool = ProxyPool.from_file(_pf)
    elif _px:
        proxy_pool = ProxyPool.from_string(_px)

    configure_evasion(pool=proxy_pool, randomize_ua=_ua)

    evasion_client = None
    if proxy_pool or _ua:
        evasion_client = build_evasion_client(
            proxy_pool=proxy_pool,
            randomize_ua=_ua,
        )

    role_manager = RoleManager.from_yaml(
        settings.roles_file,
        default_ttl=settings.auth_default_ttl,
        client=evasion_client,
        authorize_request=_authorize_role_request,
    )

    # Restore persisted sessions
    _load_sessions_into(work_dir, role_manager)

    from .discovery import Crawler
    from .jsrecon import JsReconAnalyzer
    from .exposure import ExposureChecker

    jsrecon_analyzer = JsReconAnalyzer(settings.jsrecon_config())
    exposure_checker = ExposureChecker(settings.exposure_config())

    async def _discovery_runner(job_id: str, target: str, timeout: int) -> EndpointMap:
        # Rebuild config at call time so WAF-throttle overrides (set between
        # _build_ctx and job launch) take effect.
        crawler = Crawler(role_manager, settings.discovery_config())
        return await crawler.crawl(job_id=job_id, base_url=target, timeout=timeout)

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

        return await jsrecon_analyzer.analyze(
            job_id, target, timeout,
            continuation_queue=job_manager.continuation_queue(job_id),
            is_allowed=_allowed,
            artifact_loader=lambda ref: job_manager.load_recon_artifact(job_id, ref),
            artifact_saver=lambda ref, body: job_manager.save_recon_artifact(job_id, ref, body),
        )

    async def _exposure_runner(job_id: str, target: str, timeout: int) -> ExposureResult:
        return await exposure_checker.run(job_id, target, timeout)

    job_manager = JobManager(
        settings,
        discovery_runner=_discovery_runner,
        jsrecon_runner=_jsrecon_runner,
        exposure_runner=_exposure_runner,
    )

    access_control_agent = AccessControlAgent(role_manager, settings.access_control_config())
    verifier = Verifier(role_manager, settings.verify_config())
    bola_agent = BolaAgent(role_manager, settings.bola_config())

    asset_values = scope_guard.asset_value_map()
    correlation_engine = CorrelationEngine(
        asset_values=asset_values,
        ai_hook=settings.correlation_ai_hook(),
    )

    ctx = _Ctx()
    ctx.settings = settings
    ctx.scope_guard = scope_guard
    ctx.role_manager = role_manager
    ctx.job_manager = job_manager
    ctx.access_control_agent = access_control_agent
    ctx.bola_agent = bola_agent
    ctx.verifier = verifier
    ctx.correlation_engine = correlation_engine
    ctx.work_dir = work_dir
    return ctx


def _restore_job_into_manager(ctx: _Ctx, job_id: str):
    """Load a persisted job back into the in-memory job_manager."""
    job = _load_job(ctx.work_dir, job_id)
    if job is None:
        return None
    ctx.job_manager._jobs[job_id] = job
    em = _load_endpoint_map(ctx.work_dir, job_id)
    if em is not None:
        ctx.job_manager._endpoint_maps[job_id] = em
    rec = _load_js_recon(ctx.work_dir, job_id)
    if rec is not None:
        ctx.job_manager._jsrecon[job_id] = rec
    return job


# ---------------------------------------------------------------------------
# Scope / allowlist helpers (mirrors server.py)
# ---------------------------------------------------------------------------

def _auto_add_to_allowlist(ctx: _Ctx, host: str) -> bool:
    from datetime import datetime, timezone
    path = ctx.settings.allowed_targets_file
    raw = path.read_text(encoding="utf-8") if path.exists() else "targets:\n"
    # Already covered? Check the parsed allowlist (exact host / wildcard / CIDR
    # match), not a substring of the raw file text — otherwise a distinct host
    # that merely *appears inside* an existing entry or comment is wrongly skipped.
    if any(entry.matches(host) for entry in ctx.scope_guard._entries):
        return False
    # Also skip if this exact host is already a literal target entry.
    if any(line.strip().lstrip("-").strip().strip('"\'') == host
           for line in raw.splitlines()):
        return False
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"\n  # auto-added {timestamp}\n  - {host}\n")
    ctx.scope_guard._entries = ctx.scope_guard._load_allowlist()
    return True


def _pick_scope_token(ctx: _Ctx) -> str | None:
    tokens = ctx.settings.scope_token_set
    return next(iter(tokens)) if tokens else None


def _katana_options(args) -> dict:
    """Build per-scanner options for katana from CLI flags.

    ``--headless`` renders the DOM in headless Chromium — on a client-rendered SPA
    this roughly doubles the recovered surface (route-triggered XHR/fetch that the
    static ``-jc`` pass never sees). ``--katana-depth`` raises the crawl depth.
    Returns ``{}`` when neither flag is set so the job carries no options.
    """
    opts: dict = {}
    if getattr(args, "headless", False):
        opts["headless"] = True
    depth = getattr(args, "katana_depth", None)
    if depth:
        opts["depth"] = int(depth)
    return {"katana": opts} if opts else {}


# ---------------------------------------------------------------------------
# Wait for a running job
# ---------------------------------------------------------------------------

async def _await_job(ctx: _Ctx, job) -> None:
    from .models import JobStatus
    while job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        _progress(f"[{job.status.value}] {job.completed_scanners}/{job.total_scanners} scanners done ...")
        await asyncio.sleep(3)
    _progress(f"Surface scan finished — status: {job.status.value}")


async def _await_discovery(ctx: _Ctx, job) -> None:
    """Poll until the discovery runner has produced an endpoint map."""
    from .models import JobStatus
    while job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        if ctx.job_manager.get_endpoint_map(job.job_id) is not None:
            return
        _progress(f"[discovery] {job.completed_scanners}/{job.total_scanners} scanners done, waiting for endpoint map ...")
        await asyncio.sleep(3)
    # Job finished (fast or failed) — endpoint map may or may not be present


def _evasion_kwargs(args) -> dict:
    """Extract proxy/UA args from the argparse namespace for ``_build_ctx``."""
    return {
        "proxy": getattr(args, "proxy", ""),
        "proxy_file": getattr(args, "proxy_file", ""),
        "randomize_ua": getattr(args, "randomize_ua", False),
    }


def _spawn_detached_scan(work_dir: Path) -> dict:
    """Re-exec this ``scan`` invocation as a fully detached background worker.

    The foreground process a caller launched (a shell `&`, a Bash tool call, an
    agent step) is often reaped the moment its parent returns — which is exactly
    how a multi-minute deep scan gets killed after only the surface pass ran. This
    forks a session-leader child (``start_new_session=True`` = its own process
    group, immune to the parent group being signalled), pins the job id so we can
    report it up front, and streams the child's stderr progress to a log file.

    Returns an envelope with the ``job_id`` to poll — the child writes every stage
    to disk via the deep-scan checkpoint hook, so ``leo status <job_id>`` /
    ``leo results <job_id>`` observe it to completion with no live foreground.
    """
    job_id = uuid.uuid4().hex[:16]
    job_dir = _job_dir(work_dir, job_id)
    job_dir.mkdir(parents=True, exist_ok=True)
    log_path = job_dir / "scan.log"

    # Rebuild THIS scan command minus --bg, pinning the job id we just minted.
    child_args = [a for a in sys.argv[1:] if a not in ("--bg", "--background")]
    child_args += ["--bg-job-id", job_id]
    cmd = [sys.executable, "-m", "leo", *child_args]

    log_fh = open(log_path, "ab", buffering=0)
    proc = subprocess.Popen(
        cmd,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,  # detach: survive the parent's process group dying
        cwd=os.getcwd(),
        env=os.environ.copy(),
    )
    return {
        "ok": True,
        "job_id": job_id,
        "background": True,
        "pid": proc.pid,
        "log": str(log_path),
        "message": (
            f"Scan detached (pid {proc.pid}). It runs to completion independently of "
            f"this shell. Poll with `leo status {job_id}` (deep-scan progress "
            f"checkpoints per stage) or `leo results {job_id}`; tail `{log_path}`."
        ),
    }


# ---------------------------------------------------------------------------
# cmd: scan (full_scan)
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: quick
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: import-session
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: deep
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: status
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: results
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: report
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: access-control
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: bola
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: individual scanners (ssrf, cors, csrf, jwt, oauth, tls, webinject,
#      takeover, default-creds, massassign, graphql, param-discover,
#      service-exposure, verify, correlate)
# ---------------------------------------------------------------------------



























# ---------------------------------------------------------------------------
# cmd: ratelimit
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# cmd: standalone wrappers over deepscan host-probing stages
#      (security-headers / admin-discovery / webhook-audit) — run one check
#      without a full re-scan; --url points them at a manually-found host.
# ---------------------------------------------------------------------------

def _fallback_surface(job):
    """A minimal empty EndpointMap so host-level stages can run without a crawl."""
    from .discovery.models import EndpointMap
    return EndpointMap(job_id=job.job_id, target=job.target, base_url=job.target,
                       principals=["anonymous"], endpoints=[])


async def _resolve_host_stage_ctx(args, ctx, actor: str):
    """Resolve (job, job_id, endpoint_map) for a host-probing stage command.

    ``--url`` runs ad-hoc against a scope-validated host with no prior scan
    (job_id == "" → findings returned inline, nothing persisted). Otherwise it
    restores the named job and builds its combined surface. Returns a 4-tuple
    ``(job, job_id, endpoint_map, err)`` where ``err`` is a non-None error dict
    on failure.
    """
    from .scope_guard import ScopeError

    explicit = getattr(args, "url", None)
    if explicit:
        scope_token = _pick_scope_token(ctx)
        if not scope_token:
            return None, "", None, _err_out("No VULNSCAN_SCOPE_TOKENS configured.",
                                            reason="no_scope_tokens")
        host = ctx.scope_guard._extract_host(explicit)
        if _auto_add_to_allowlist(ctx, host):
            _progress(f"Auto-added {host} to allowlist.")
        try:
            ctx.scope_guard.validate(explicit, scope_token, actor=actor)
        except ScopeError as exc:
            return None, "", None, _err_out(str(exc), reason="scope_rejected")
        from .models import JobStatus, ScanJob
        job = ScanJob(job_id="adhoc", target=explicit, scanners=[], status=JobStatus.DONE)
        return job, "", _fallback_surface(job), None

    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return None, "", None, job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return None, "", None, _err_out(f"Job '{job_id}' not found.", reason="not_found")
    from .surface import combined_endpoint_map
    em = combined_endpoint_map(ctx.job_manager, job_id, job) or _fallback_surface(job)
    return job, job_id, em, None














# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _require_job_id(args, ctx: _Ctx) -> str | dict:
    job_id = getattr(args, "job_id", None) or _latest_job_id(ctx.work_dir)
    if not job_id:
        return _err_out("No job_id given and no previous scans found.", reason="no_job")
    return job_id


def _append_result(ctx: _Ctx, job, scanner: str, category: str, findings: list) -> None:
    """Attach ``findings`` as a dedicated ScannerResult named after the scanner
    that produced them, then persist.

    Replaces any prior result from the same scanner (so re-running a standalone
    detector refreshes rather than duplicates), and always records a result even
    when there are zero findings — so provenance is correct and nothing is
    silently dropped onto an unrelated scanner's result.
    """
    from .models import ScannerResult, ScannerStatus

    job.results = [r for r in job.results if r.scanner != scanner]
    job.results.append(ScannerResult(
        scanner=scanner,
        category=category,
        status=ScannerStatus.DONE,
        findings=list(findings),
        summary=f"{len(findings)} finding(s) from {scanner}",
    ))
    _save_job(ctx.work_dir, job)


from . import cli_parser as _cli_parser

# Command handlers live in the cli_* modules; the parser builder resolves them by
# name off this module's globals(), so they must be imported into this namespace.
# (These imports were lost in the tibex→leo rebrand — see docs/MISSING_MODULES.md.)
from .cli_detectors import (  # noqa: E402,F401
    cmd_access_control, cmd_admin_discovery, cmd_bola, cmd_cors, cmd_csrf,
    cmd_default_creds, cmd_graphql, cmd_jwt, cmd_massassign, cmd_oauth,
    cmd_param_discover, cmd_ratelimit, cmd_security_headers, cmd_service_exposure,
    cmd_ssrf, cmd_takeover, cmd_tls, cmd_user_enum, cmd_verify, cmd_webhook_audit,
    cmd_webinject,
)
from .cli_analysis import (  # noqa: E402,F401
    cmd_codescan, cmd_correlate, cmd_endpoint_map, cmd_ingest_schema, cmd_js_recon,
)
from .cli_jobs import (  # noqa: E402,F401
    cmd_deep, cmd_import_session, cmd_report, cmd_results, cmd_status,
)
from .cli_misc import cmd_projects, cmd_scanners, cmd_sessions  # noqa: E402,F401
from .cli_scanning import cmd_quick, cmd_scan  # noqa: E402,F401

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    return _cli_parser.build_parser(globals())


def main() -> None:
    p = _build_parser()
    args = p.parse_args()

    try:
        if getattr(args, "async_cmd", False):
            result = asyncio.run(args.func(args))
        else:
            result = args.func(args)
    except KeyboardInterrupt:
        _progress("Interrupted.")
        sys.exit(1)
    except Exception as exc:
        _out({"ok": False, "error": str(exc)})
        sys.exit(1)

    if result is not None:
        _out(result)

    sys.exit(0 if (result is None or result.get("ok")) else 1)
