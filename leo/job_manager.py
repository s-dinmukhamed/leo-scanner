"""Asynchronous job manager.

Scans are long-running, so :meth:`JobManager.start_job` returns a ``job_id``
immediately and the scanners run in a background ``asyncio`` task. Callers poll
:meth:`get` for status/progress and results. Scanners within a job run
concurrently, bounded by ``max_concurrency``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Awaitable, Callable, Optional

from . import job_store

if TYPE_CHECKING:
    from .access_control.models import AccessControlReport
    from .verification.models import VerificationReport
from .auth.models import ScanAuth
from .config import Settings
from .discovery import DISCOVERY_SCANNER
from .discovery.models import Endpoint, EndpointMap
from .discovery.importer import merge_observations
from .engagement import EngagementMemory, scope_key_from_tokens
from .exposure import EXPOSURE_SCANNER
from .exposure.models import ExposureResult
from .jsrecon import JSRECON_SCANNER
from .jsrecon.models import JsReconResult
from .models import JobStatus, ScanJob, ScannerResult, ScannerStatus, Severity
from .scanners import get_scanner

logger = logging.getLogger("leo.jobs")

#: A discovery runner: ``(job_id, target, timeout) -> EndpointMap``.
DiscoveryRunner = Callable[[str, str, int], Awaitable[EndpointMap]]
#: A JS-recon runner: ``(job_id, target, timeout) -> JsReconResult``.
JsReconRunner = Callable[[str, str, int], Awaitable[JsReconResult]]
#: An exposure runner: ``(job_id, target, timeout) -> ExposureResult``.
ExposureRunner = Callable[[str, str, int], Awaitable[ExposureResult]]
# The browser runner imports its own observations into the canonical job.
BrowserRunner = Callable[[str, str, int], Awaitable[dict]]


class JobManager:
    """Owns the lifecycle of scan jobs and their background tasks."""

    def __init__(
        self,
        settings: Settings,
        discovery_runner: Optional[DiscoveryRunner] = None,
        jsrecon_runner: Optional[JsReconRunner] = None,
        exposure_runner: Optional[ExposureRunner] = None,
        on_scanner_result: Optional[
            "Callable[[ScanJob, ScannerResult], Awaitable[None]]"
        ] = None,
        recon_artifact_loader: Optional[Callable[[str], object]] = None,
        browser_runner: Optional[BrowserRunner] = None,
    ) -> None:
        self._settings = settings
        self._work_dir = settings.work_dir
        try:
            self._engagement_memory: EngagementMemory | None = EngagementMemory(
                self._work_dir / "engagements.db"
            )
        except Exception:
            # Cross-job memory is valuable but must never stop an authorized scan.
            logger.exception("Could not initialize engagement memory")
            self._engagement_memory = None
        self._discovery_runner = discovery_runner
        self._jsrecon_runner = jsrecon_runner
        self._exposure_runner = exposure_runner
        # Fired the moment each scanner finishes (not after the whole batch), so a
        # finished scanner's findings can be correlated/surfaced immediately instead
        # of waiting on the slowest sibling. Optional — None keeps pure batch results.
        self._on_scanner_result = on_scanner_result
        # Optional read-only evidence provider (for example Burp MCP response
        # artifacts). It never authorizes replay of the captured request.
        self._recon_artifact_loader = recon_artifact_loader
        self._browser_runner = browser_runner
        self._jobs: dict[str, ScanJob] = {}
        self._continuation_queues: dict[str, object] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._endpoint_maps: dict[str, EndpointMap] = {}
        self._jsrecon: dict[str, JsReconResult] = {}
        self._access_control: dict[str, "AccessControlReport"] = {}
        self._verifications: dict[str, "VerificationReport"] = {}
        self._verification_versions: dict[str, str] = {}
        self._sem = asyncio.Semaphore(settings.max_concurrency)
        self._load_persisted_jobs()

    def set_recon_artifact_loader(self, loader: Optional[Callable[[str], object]]) -> None:
        """Set the optional read-only provider used to analyze imported evidence."""
        self._recon_artifact_loader = loader

    def get_recon_artifact_loader(self) -> Optional[Callable[[str], object]]:
        return self._recon_artifact_loader

    def save_recon_artifact(self, job_id: str, artifact_ref: str, body: bytes) -> None:
        """Save a complete browser response under the canonical job's artifacts."""
        job_store.save_recon_artifact(self._work_dir, job_id, artifact_ref, body)

    async def load_recon_artifact(self, job_id: str, artifact_ref: str):
        """Load job-local evidence first, then fall back to the configured provider."""
        body = job_store.load_recon_artifact(self._work_dir, job_id, artifact_ref)
        if body is not None:
            return body
        if self._recon_artifact_loader is None:
            return None
        result = self._recon_artifact_loader(artifact_ref)
        if asyncio.iscoroutine(result):
            result = await result
        return result

    def enqueue_js_artifact(
        self, job_id: str, *, url: str, parent_ref: str | None,
        artifact_ref: str, content_hash: str, source: str,
        auth_context: dict[str, str] | None = None,
        artifact_kind: str = "captured_js",
    ):
        """Route a captured JS artifact into the job's existing continuation queue."""
        from urllib.parse import urlsplit
        if urlsplit(url).scheme not in {"http", "https"}:
            return None
        safe_context = {
            str(key): str(value) for key, value in (auth_context or {}).items()
            if key in {"role", "principal", "auth_state", "session_ref", "tenant_ref"}
        }
        role = safe_context.get("role") or safe_context.get("principal")
        task, _ = self.continuation_queue(job_id).enqueue(
            action="js_asset", object_ref=url, input_version=content_hash,
            principal_ref=role, auth_context=safe_context,
            collector=source, host_key=urlsplit(url).hostname or "",
            request_mode="analysis_only", artifact_ref=artifact_ref,
            parent_ref=parent_ref, artifact_kind=artifact_kind,
            source_map_bundle_ref=url if artifact_kind == "sourcemap" else None,
            source_map_depth=1 if artifact_kind == "sourcemap" else 0,
        )
        return task

    def enqueue_schema_artifact(
        self, job_id: str, *, url: str, artifact_ref: str,
        content_hash: str, source: str,
        auth_context: dict[str, str] | None = None,
        parent_ref: str | None = None,
    ):
        """Schedule saved documentation/GraphQL bodies for analysis only."""
        from urllib.parse import urlsplit
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        safe_context = {
            str(key): str(value) for key, value in (auth_context or {}).items()
            if key in {"role", "principal", "auth_state", "session_ref", "tenant_ref"}
        }
        task, _ = self.continuation_queue(job_id).enqueue(
            action="schema_reference", object_ref=url, input_version=content_hash,
            principal_ref=safe_context.get("role") or safe_context.get("principal"),
            auth_context=safe_context, collector="schema", host_key=parsed.hostname.lower(),
            request_mode="analysis_only", artifact_ref=artifact_ref,
            parent_ref=parent_ref, artifact_kind=f"{source}_schema",
        )
        return task

    def _load_persisted_jobs(self, recent: int = 50) -> None:
        """Populate in-memory cache from the N most-recently modified job dirs."""
        try:
            if not self._work_dir.exists():
                return
            dirs = [d for d in self._work_dir.iterdir() if d.is_dir()]
            # Sort by modification time descending; load only the freshest N.
            dirs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
            for job_dir in dirs[:recent]:
                job = job_store.load_job(self._work_dir, job_dir.name)
                if job is not None:
                    if job._target_model is None:
                        model = job_store.load_target_model(self._work_dir, job.job_id)
                        if model:
                            job._target_model = model
                    self._jobs[job.job_id] = job
        except Exception:
            logger.debug("suppressed exception", exc_info=True)

    # -- public API --------------------------------------------------------

    def start_job(
        self,
        target: str,
        scanners: list[str],
        auth: ScanAuth | None = None,
        scanner_options: dict[str, dict] | None = None,
        job_id: str | None = None,
    ) -> ScanJob:
        """Create a job and schedule it on the running event loop.

        Returns immediately with a ``queued`` job; scanning proceeds in the
        background. Caller is responsible for having validated scope (and resolved
        the optional ``auth`` session) first. ``auth`` is kept off the
        :class:`ScanJob` model so secrets never reach ``get_scan_results``.

        ``job_id`` lets the caller pin a pre-generated id (used by ``leo scan
        --bg``, which prints the id to the user *before* forking the detached
        worker that actually runs the scan). Defaults to a fresh random id.
        """
        if os.environ.get("LEO_PRODUCT_RUN_ID") and os.environ.get("LEO_PRODUCT_STOPPING") == "1":
            raise RuntimeError("Product run is stopping; new jobs are disabled")
        job_id = job_id or uuid.uuid4().hex[:16]
        job = ScanJob(
            job_id=job_id,
            target=target,
            scanners=list(scanners),
            scanner_options=dict(scanner_options or {}),
            total_scanners=len(scanners),
        )
        self._jobs[job_id] = job
        self._continuation_queues.pop(job_id, None)
        job_store.save_job(self._work_dir, job)  # queued state on disk immediately
        if os.environ.get("LEO_PRODUCT_RUN_ID"):
            job_store.atomic_json(self._work_dir / job_id / "product-run.json", {"run_id": os.environ["LEO_PRODUCT_RUN_ID"]})
        if self._engagement_memory is not None:
            try:
                self._engagement_memory.link_job(
                    target,
                    job_id,
                    scope_key=scope_key_from_tokens(self._settings.scope_token_set),
                )
            except Exception:
                # A locked/corrupt ledger must not block the scan path.
                logger.exception("Could not link job %s to engagement memory", job_id)
        task = asyncio.create_task(self._run_job(job, auth), name=f"scan-{job_id}")
        self._tasks[job_id] = task
        task.add_done_callback(lambda t: self._tasks.pop(job_id, None))
        logger.info("Queued job %s for %s with scanners %s", job_id, target, scanners)
        return job

    def get(self, job_id: str) -> ScanJob | None:
        """Return the job state, or ``None`` if the id is unknown.

        Falls back to the on-disk store and rehydrates into memory, so a job
        started before a server restart is still resolvable by id.
        """
        job = self._jobs.get(job_id)
        if job is None:
            job = job_store.load_job(self._work_dir, job_id)
            if job is not None:
                if job._target_model is None:
                    model = job_store.load_target_model(self._work_dir, job_id)
                    if model:
                        job._target_model = model
                self._jobs[job_id] = job
        return job

    def get_endpoint_map(self, job_id: str) -> EndpointMap | None:
        """Return the endpoint map produced by a job's discovery run, if any."""
        em = self._endpoint_maps.get(job_id)
        if em is None:
            em = job_store.load_endpoint_map(self._work_dir, job_id)
            if em is not None:
                self._endpoint_maps[job_id] = em
        return em

    def continuation_queue(self, job_id: str):
        """Return the job-backed continuation queue, recovering interrupted work once."""
        queue = self._continuation_queues.get(job_id)
        if queue is not None:
            return queue
        job = self.get(job_id)
        if job is None:
            raise KeyError(f"unknown job_id: {job_id}")
        from .continuation_queue import ContinuationQueue

        queue = ContinuationQueue(job, self._work_dir)
        self._continuation_queues[job_id] = queue
        return queue

    def import_observations(
        self, job_id: str, observations: EndpointMap | list[Endpoint], *,
        stage: str, status: dict | None = None,
    ) -> EndpointMap:
        """Merge normalized collector observations into this job's canonical map."""
        job = self.get(job_id)
        if job is None:
            raise KeyError(f"unknown job_id: {job_id}")
        current = self.get_endpoint_map(job_id)
        merged = merge_observations(
            current, observations, job_id=job_id, target=job.target,
        )
        self._endpoint_maps[job_id] = merged
        job_store.save_endpoint_map(self._work_dir, job_id, merged)
        if isinstance(observations, EndpointMap):
            imported_rows = observations.endpoints
        else:
            imported_rows = observations
        self._enqueue_imported_traffic_analysis(job_id, imported_rows)
        job.stages[stage] = dict(status or {
            "ok": True, "status": "done", "observations": len(observations.endpoints)
            if isinstance(observations, EndpointMap) else len(observations),
        })
        job_store.save_job(self._work_dir, job)
        return merged

    def _enqueue_imported_traffic_analysis(self, job_id: str, endpoints: list[Endpoint]) -> None:
        """Queue analysis of Burp artifacts without granting request replay."""
        queue = None
        for endpoint in endpoints:
            for observation in endpoint.observations:
                source = (observation.source or "").lower()
                if "burp" not in source:
                    continue
                # Results parsed from an imported artifact carry a synthetic recon
                # evidence reference. They are canonical observations, not another
                # Burp capture to schedule recursively.
                if (observation.evidence_ref or "").startswith("recon:"):
                    continue
                url = observation.resolved_url or observation.original_url or ""
                if not url:
                    continue
                path = url.split("?", 1)[0].lower()
                is_sourcemap = path.endswith(".map")
                is_schema_path = path.endswith((".yaml", ".yml", ".graphql", ".gql")) or any(
                    token in path for token in ("openapi", "swagger", "graphql", "schema")
                )
                action = (
                    "js_asset" if is_sourcemap or path.endswith((".js", ".mjs", ".cjs"))
                    else "schema_reference" if is_schema_path else "page"
                )
                evidence_ref = observation.evidence_ref or (
                    f"{job_id}:burp-observation:{observation.method}:{url}"
                )
                version_material = "\0".join((
                    source, observation.method, url, evidence_ref,
                ))
                input_version = hashlib.sha256(version_material.encode()).hexdigest()
                role_context = observation.role_context or {}
                principal_ref = str(
                    role_context.get("principal") or role_context.get("role") or ""
                ) or None
                auth_context = {key: str(role_context[key]) for key in (
                    "role", "principal", "auth_state", "session_ref", "tenant_ref",
                ) if role_context.get(key) is not None}
                if queue is None:
                    queue = self.continuation_queue(job_id)
                from urllib.parse import urlsplit
                host_key = endpoint.host or urlsplit(url).hostname or ""
                queue.enqueue(
                    action=action, object_ref=url, input_version=input_version,
                    principal_ref=principal_ref, auth_context=auth_context,
                    collector="burp", host_key=host_key,
                    request_mode="analysis_only", artifact_ref=evidence_ref,
                    artifact_kind=("sourcemap" if is_sourcemap else
                                   "captured_js" if action == "js_asset" else
                                   "captured_schema" if action == "schema_reference" else
                                   "captured_document"),
                    source_map_bundle_ref=url if is_sourcemap else None,
                    source_map_depth=1 if is_sourcemap else 0,
                )

    def record_stage(self, job_id: str, stage: str, status: dict) -> None:
        """Persist one named collector stage result without changing other stages."""
        job = self.get(job_id)
        if job is None:
            return
        job.stages[stage] = dict(status)
        job_store.save_job(self._work_dir, job)

    def get_js_recon(self, job_id: str) -> JsReconResult | None:
        """Return the JS-recon result for a job, if one has been run."""
        rec = self._jsrecon.get(job_id)
        if rec is None:
            rec = job_store.load_js_recon(self._work_dir, job_id)
            if rec is not None:
                self._jsrecon[job_id] = rec
        return rec

    def set_access_control_report(self, job_id: str, report: "AccessControlReport") -> None:
        """Store the access-control report produced for a job."""
        self._access_control[job_id] = report
        job_store.atomic_json(self._work_dir / job_id / "access-control.json", report.model_dump(mode="json"))

    def get_access_control_report(self, job_id: str) -> "AccessControlReport | None":
        """Return the access-control report for a job, if one has been run."""
        if job_id not in self._access_control:
            from .access_control.models import AccessControlReport
            data = job_store.read_json(self._work_dir / job_id / "access-control.json")
            if data:
                self._access_control[job_id] = AccessControlReport.model_validate(data)
        return self._access_control.get(job_id)

    def set_verification_report(self, job_id: str, report: "VerificationReport") -> None:
        """Store the verification report produced for a job."""
        self._verifications[job_id] = report
        job = self.get(job_id)
        version = job_store.findings_revision(job, self.get_access_control_report(job_id)) if job else ""
        self._verification_versions[job_id] = version
        job_store.atomic_json(self._work_dir / job_id / "verification.json", {"version": version, "report": report.model_dump(mode="json")})

    def get_verification_report(self, job_id: str) -> "VerificationReport | None":
        """Return the verification report for a job, if one has been run."""
        if job_id not in self._verifications:
            from .verification.models import VerificationReport
            data = job_store.read_json(self._work_dir / job_id / "verification.json")
            if data:
                self._verifications[job_id] = VerificationReport.model_validate(data["report"])
                self._verification_versions[job_id] = data.get("version", "")
        job = self.get(job_id)
        if job is not None and job_id in self._verifications:
            if self._verification_versions.get(job_id) != job_store.findings_revision(job, self.get_access_control_report(job_id)):
                return None
        return self._verifications.get(job_id)

    def list_jobs(self) -> list[ScanJob]:
        """Return all known jobs (newest first)."""
        return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    @property
    def engagement_memory(self) -> EngagementMemory | None:
        """Cross-job attack ledger, or ``None`` when persistence is unavailable."""
        return self._engagement_memory

    async def shutdown(self) -> None:
        """Cancel any in-flight jobs (used on server shutdown / tests)."""
        for task in list(self._tasks.values()):
            task.cancel()
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)

    # -- internals ---------------------------------------------------------

    async def _run_job(self, job: ScanJob, auth: ScanAuth | None = None) -> None:
        """Run every scanner for ``job`` concurrently, recording each result the
        moment it finishes so downstream analysis need not wait for the slowest.

        ``job.results`` is populated incrementally in completion order (a fast
        scanner's findings are queryable via ``get_scan_results`` while a slow
        sibling is still running), and the optional per-scanner hook fires per
        result for immediate correlation/surfacing.
        """
        job.status = JobStatus.RUNNING
        job.started_at = datetime.now(timezone.utc)
        job.results = []
        job_store.save_job(self._work_dir, job)
        try:
            async def _run_and_record(name: str) -> None:
                result = await self._run_one(job, name, auth)
                job.results.append(result)
                stage = result.scanner
                stage_status = {
                    "ok": result.status is ScannerStatus.DONE,
                    "status": result.status.value,
                    "findings": len(result.findings),
                }
                if result.error:
                    stage_status["error"] = result.error
                job.stages[stage] = stage_status
                try:
                    self._import_result_surface(job)
                except Exception as exc:
                    # Import failures are visible but never discard sibling results.
                    job.stages[f"{stage}:observation_import"] = {
                        "ok": False, "status": "failed", "error": str(exc),
                    }
                    logger.exception("Observation import failed for %s/%s", job.job_id, stage)
                # Persist incrementally so a mid-scan restart keeps partial results.
                job_store.save_job(self._work_dir, job)
                self._record_scanner_memory(job, result, authenticated=auth is not None)
                if self._on_scanner_result is not None:
                    try:
                        await self._on_scanner_result(job, result)
                    except Exception:  # a hook failure must never fail the scan
                        logger.exception(
                            "on_scanner_result hook failed for %s/%s",
                            job.job_id, result.scanner,
                        )

            await asyncio.gather(*(_run_and_record(name) for name in job.scanners))
            job.status = JobStatus.DONE
        except asyncio.CancelledError:
            job.status = JobStatus.FAILED
            job.error = "Job cancelled."
            raise
        except Exception as exc:  # defensive: orchestration-level failure
            logger.exception("Job %s failed", job.job_id)
            job.status = JobStatus.FAILED
            job.error = str(exc)
        finally:
            job.finished_at = datetime.now(timezone.utc)
            job_store.save_job(self._work_dir, job)  # final status + results on disk
            logger.info("Job %s finished with status %s", job.job_id, job.status)

    def _import_result_surface(self, job: ScanJob) -> None:
        """Fold all currently available normalized collector output into the job map."""
        from .surface import combined_endpoint_map

        candidate = combined_endpoint_map(self, job.job_id, job)
        has_host_observation = any(
            result.scanner in {"cert_san", "passive_dns", "host_discovery", "subfinder"}
            and result.findings
            for result in job.results
        )
        if candidate is None and has_host_observation:
            candidate = EndpointMap(
                job_id=job.job_id, target=job.target, base_url=job.target,
            )
        if candidate is not None:
            # Host-discovery findings carry a concrete sibling origin but no API
            # route or method. Keep that uncertainty explicit in the same map.
            from urllib.parse import urlparse
            from .discovery.models import EndpointObservation
            host_rows: list[Endpoint] = []
            for result in job.results:
                if result.scanner not in {"cert_san", "passive_dns", "host_discovery", "subfinder"}:
                    continue
                for finding in result.findings:
                    parsed = urlparse(finding.endpoint or "")
                    if not parsed.hostname:
                        continue
                    host_rows.append(Endpoint(
                        path_template=parsed.path or "/", method="UNKNOWN",
                        source=result.scanner,
                        scheme=parsed.scheme or None, host=parsed.hostname,
                        effective_port=parsed.port,
                        observations=[EndpointObservation(
                            source=result.scanner, route_type="unknown", method="UNKNOWN",
                            original_url=finding.endpoint, resolved_url=finding.endpoint,
                            evidence_ref=(
                                f"{job.job_id}:{result.scanner}:{finding.name}:{finding.endpoint}"
                            ),
                        )],
                    ))
            if host_rows:
                candidate.endpoints = merge_observations(
                    candidate, host_rows, job_id=job.job_id, target=job.target,
                ).endpoints
            self.import_observations(
                job.job_id, candidate, stage="recon_surface",
                status={"ok": True, "status": "done", "endpoints": len(candidate.endpoints)},
            )

    def _record_scanner_memory(
        self,
        job: ScanJob,
        result: ScannerResult,
        *,
        authenticated: bool,
    ) -> None:
        """Mirror one completed scanner into the cross-job ledger.

        A successful adapter with no high/critical finding is a trustworthy
        negative only when its own result is healthy. Timeouts, skips, crashes,
        WAF/block markers, and transport errors stay ``partial`` so a later
        session will not mistake blindness for clean coverage.
        """
        if self._engagement_memory is None:
            return
        try:
            severities = {f.severity for f in result.findings}
            summary = (result.summary or "").lower()
            error = (result.error or "").lower()
            blind_markers = (
                "waf", "blocked", "forbidden", "timeout", "timed out",
                "unreachable", "connection", "rate limit", "captcha", "challenge",
            )
            blind = result.status is not ScannerStatus.DONE or any(
                marker in f"{summary} {error}" for marker in blind_markers
            )
            if Severity.CRITICAL in severities:
                memory_result = "crit"
            elif Severity.HIGH in severities:
                memory_result = "high"
            elif blind:
                memory_result = "partial"
            else:
                memory_result = "clean"
            self._engagement_memory.record_probe(
                job_id=job.job_id,
                tool=result.scanner,
                vuln_class=f"scanner:{result.scanner}",
                endpoint=job.target,
                roles=["authenticated" if authenticated else "anonymous"],
                result=memory_result,
                note=(result.summary or result.error or result.status.value)[:1000],
                request={"scanner_options": job.scanner_options.get(result.scanner, {})},
                context={"scanner": result.scanner},
                metadata={
                    "scanner_status": result.status.value,
                    "findings": len(result.findings),
                    "duration_s": result.duration_s,
                },
            )
        except Exception:
            logger.exception(
                "Could not record scanner engagement memory for %s/%s",
                job.job_id,
                result.scanner,
            )

    async def _run_one(
        self, job: ScanJob, scanner_name: str, auth: ScanAuth | None
    ) -> ScannerResult:
        """Run a single scanner (or an in-process engine) under the semaphore."""
        if scanner_name == DISCOVERY_SCANNER:
            return await self._run_discovery(job)
        if scanner_name == JSRECON_SCANNER:
            return await self._run_jsrecon(job)
        if scanner_name == EXPOSURE_SCANNER:
            return await self._run_exposure(job)

        async with self._sem:
            try:
                scanner = get_scanner(scanner_name)
            except KeyError as exc:
                result = ScannerResult(
                    scanner=scanner_name,
                    category="unknown",
                    status=ScannerStatus.FAILED,
                    error=str(exc),
                )
            else:
                auth_options = (
                    {"auth_headers": auth.headers, "auth_cookies": auth.cookies}
                    if auth and not auth.is_empty()
                    else {}
                )
                extra_options = job.scanner_options.get(scanner_name, {})
                # The global scan_timeout is a HARD CEILING, not the value forced on
                # every scanner. Each adapter declares its own default_timeout (recon
                # tools want ~2-3 min; a hung tarpitted connection must not cost the
                # full ceiling). Let the scanner's own budget win when it is smaller.
                scanner_budget = getattr(scanner, "default_timeout", None) or self._settings.scan_timeout
                per_scanner_timeout = min(scanner_budget, self._settings.scan_timeout)
                result = await scanner.run(
                    target=job.target,
                    work_dir=self._settings.work_dir / job.job_id,
                    timeout=per_scanner_timeout,
                    **auth_options,
                    **extra_options,
                )
            job.completed_scanners += 1
            return result

    async def _run_discovery(self, job: ScanJob) -> ScannerResult:
        """Run the endpoint-discovery crawler as an in-process pseudo-scanner."""
        async with self._sem:
            started = time.monotonic()
            if self._discovery_runner is None:
                result = ScannerResult(
                    scanner=DISCOVERY_SCANNER,
                    category="discovery",
                    status=ScannerStatus.FAILED,
                    error="Discovery is not configured on this server.",
                )
            else:
                try:
                    # The crawler has its own budget, but keep a manager-level
                    # wall clock as a last line of defence.  A broken runner or
                    # third-party client must not leave the whole job in
                    # ``running`` forever.
                    timeout = min(
                        self._settings.scan_timeout,
                        getattr(self._settings, "discovery_total_timeout", self._settings.scan_timeout),
                    )
                    emap = await asyncio.wait_for(
                        self._discovery_runner(job.job_id, job.target, timeout),
                        timeout=timeout,
                    )
                    self.import_observations(job.job_id, emap, stage=DISCOVERY_SCANNER,
                        status={"ok": True, "status": "done",
                                "observations": len(emap.endpoints)})
                    result = ScannerResult(
                        scanner=DISCOVERY_SCANNER,
                        category="discovery",
                        status=ScannerStatus.DONE,
                        summary=(
                            f"{emap.stats.total_endpoints} endpoints, "
                            f"{emap.stats.total_requests} requests across "
                            f"{len(emap.principals)} principal(s)"
                        ),
                        duration_s=round(time.monotonic() - started, 3),
                    )
                except Exception as exc:  # crawler-level failure
                    logger.exception("Discovery failed for job %s", job.job_id)
                    result = ScannerResult(
                        scanner=DISCOVERY_SCANNER,
                        category="discovery",
                        status=ScannerStatus.FAILED,
                        error=str(exc),
                        duration_s=round(time.monotonic() - started, 3),
                    )
            # Browser discovery is an independent observation source: a failed
            # HTTP crawl must not hide a working SPA surface. Its failure stays
            # visible as a coverage gap without discarding HTTP observations.
            if self._browser_runner is not None:
                try:
                    browser = await self._browser_runner(
                        job.job_id, job.target, min(self._settings.scan_timeout, 60),
                    )
                    if not browser.get("ok") or not (
                        browser.get("observation_import") or {}
                    ).get("ok"):
                        reason = browser.get("reason") or browser.get("error") or "observation_import_failed"
                        unavailable = any(marker in str(reason).lower() for marker in (
                            "not installed", "executable doesn't exist", "browser executable",
                        ))
                        self.record_stage(job.job_id, "playwright", {
                            "ok": False,
                            "status": "untested" if unavailable else "failed",
                            "reason": str(reason), "coverage": browser.get("coverage", {}),
                        })
                except Exception as browser_exc:
                    logger.exception("Browser discovery failed for job %s", job.job_id)
                    self.record_stage(job.job_id, "playwright", {
                        "ok": False, "status": "failed",
                        "reason": f"{type(browser_exc).__name__}: {browser_exc}",
                    })
            job.completed_scanners += 1
            return result

    async def _run_jsrecon(self, job: ScanJob) -> ScannerResult:
        """Run JS-bundle recon as an in-process pseudo-scanner."""
        async with self._sem:
            started = time.monotonic()
            if self._jsrecon_runner is None:
                result = ScannerResult(
                    scanner=JSRECON_SCANNER, category="recon",
                    status=ScannerStatus.FAILED,
                    error="JS recon is not configured on this server.",
                )
            else:
                try:
                    timeout = min(
                        self._settings.scan_timeout,
                        getattr(self._settings, "jsrecon_total_timeout", self._settings.scan_timeout),
                    )
                    rec = await asyncio.wait_for(
                        self._jsrecon_runner(job.job_id, job.target, timeout),
                        timeout=timeout,
                    )
                    self._jsrecon[job.job_id] = rec
                    job_store.save_js_recon(self._work_dir, job.job_id, rec)
                    result = ScannerResult(
                        scanner=JSRECON_SCANNER, category="recon",
                        status=ScannerStatus.DONE,
                        findings=rec.findings,
                        summary=(
                            f"{len(rec.secrets)} secret(s), {len(rec.routes)} route(s) "
                            f"from {rec.stats.get('bundles', 0)} bundle(s)"
                        ),
                        duration_s=round(time.monotonic() - started, 3),
                    )
                except Exception as exc:
                    logger.exception("JS recon failed for job %s", job.job_id)
                    result = ScannerResult(
                        scanner=JSRECON_SCANNER, category="recon",
                        status=ScannerStatus.FAILED,
                        error=str(exc),
                        duration_s=round(time.monotonic() - started, 3),
                    )
            job.completed_scanners += 1
            return result

    async def _run_exposure(self, job: ScanJob) -> ScannerResult:
        """Run the critical-exposure checker as an in-process pseudo-scanner."""
        async with self._sem:
            started = time.monotonic()
            if self._exposure_runner is None:
                result = ScannerResult(
                    scanner=EXPOSURE_SCANNER, category="exposure",
                    status=ScannerStatus.FAILED,
                    error="Exposure scanning is not configured on this server.",
                )
            else:
                try:
                    timeout = min(
                        self._settings.scan_timeout,
                        getattr(self._settings, "exposure_total_timeout", self._settings.scan_timeout),
                    )
                    rec = await asyncio.wait_for(
                        self._exposure_runner(job.job_id, job.target, timeout),
                        timeout=timeout,
                    )
                    result = ScannerResult(
                        scanner=EXPOSURE_SCANNER, category="exposure",
                        status=ScannerStatus.DONE,
                        findings=rec.findings,
                        summary=f"{len(rec.findings)} critical exposure(s) in {rec.stats.get('requests', 0)} request(s)",
                        duration_s=round(time.monotonic() - started, 3),
                    )
                except Exception as exc:
                    logger.exception("Exposure scan failed for job %s", job.job_id)
                    result = ScannerResult(
                        scanner=EXPOSURE_SCANNER, category="exposure",
                        status=ScannerStatus.FAILED,
                        error=str(exc),
                        duration_s=round(time.monotonic() - started, 3),
                    )
            job.completed_scanners += 1
            return result
