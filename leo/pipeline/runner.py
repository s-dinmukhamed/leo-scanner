"""The pipeline runner: one call that scans, diffs, gates, and returns a result.

Used by both the ``run_pipeline_scan`` MCP tool and the ``vulnscan-pipeline`` CLI.
It is constructed with the already-wired orchestrator components (dependency
injection) so it stays testable and avoids importing the server.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Optional

from ..config import Settings
from ..discovery import DISCOVERY_SCANNER
from ..models import JobStatus
from ..scope_guard import ScopeError
from .baseline import BaselineStore
from .diff import compute_diff
from .gate import EXIT_ERROR, apply_gate
from .models import PipelineConfig, PipelineResult

logger = logging.getLogger("leo.pipeline")


class PipelineRunner:
    """Runs a full, non-interactive scan-and-gate cycle for CI/CD."""

    def __init__(
        self,
        scope_guard,
        job_manager,
        role_manager,
        access_control_agent,
        verifier,
        correlation_engine,
        baseline_store: BaselineStore,
        gather_fn: Callable,
        config: PipelineConfig,
        settings: Settings,
    ) -> None:
        self._scope_guard = scope_guard
        self._job_manager = job_manager
        self._role_manager = role_manager
        self._access_control_agent = access_control_agent
        self._verifier = verifier
        self._correlation_engine = correlation_engine
        self._baseline_store = baseline_store
        self._gather_fn = gather_fn
        self._config = config
        self._settings = settings

    async def run(
        self,
        target: str,
        scope_token: str,
        scanners: Optional[list[str]] = None,
        baseline_key: Optional[str] = None,
        update_baseline: bool = False,
        gate_severity: Optional[str] = None,
        commit: Optional[str] = None,
        actor: str = "ci-pipeline",
        active: bool = False,
    ) -> PipelineResult:
        """Execute the pipeline and return a machine-readable result.

        The result's ``exit_code`` is the release-gate verdict (0 pass, 1 gate
        failed, 2 error) — the CLI maps it straight to the process exit code.

        ``active=True`` selects the active profile: nuclei runs with ``-dast``
        (parameter fuzzing for SQLi/LFI/XXE/XSS/SSRF). This sends payloads, so it
        is opt-in and only appropriate against staging or explicitly authorized
        targets — never the default.
        """
        gate_severity = gate_severity or self._config.gate_severity

        # 1) Scope authorization (errors are exit code 2).
        try:
            parsed = self._scope_guard.validate(target, scope_token, actor=actor)
        except ScopeError as exc:
            return PipelineResult(
                ok=False, status="error", exit_code=EXIT_ERROR, target=target,
                error=str(exc),
            )

        # 2) Run the scan job (scanners + discovery), then access-control + verify.
        #    Provision each scanner's derivable defaults (naabu ports) under the active
        #    profile's payload options, so port-recon runs instead of erroring.
        from ..scanners import blanket_scanner_options

        scanners = scanners or self._default_scanners(active)
        scanner_options = {**blanket_scanner_options(scanners), **self._scanner_options(active)}
        job = self._job_manager.start_job(
            parsed.raw, scanners, scanner_options=scanner_options or None
        )
        job = await self._await_job(job.job_id)

        await self._maybe_access_control(job)
        await self._maybe_active_engines(job, active)
        await self._maybe_verify(job, active)

        # 3) Correlate everything (with verification overlay).
        findings, status_by_fp = self._gather_fn(self._job_manager, job.job_id, job)
        result = self._correlation_engine.correlate(job.job_id, findings, status_by_fp)

        # 4) Diff against baseline and apply the release gate.
        key = baseline_key or target
        baseline = self._baseline_store.load(key)
        diff = compute_diff(baseline, result.deduped_findings)
        gate = apply_gate(
            diff, gate_severity, self._config.gate_confirmed_only,
            self._config.fail_without_baseline,
        )

        # 5) Optionally save the current run as the new baseline.
        baseline_updated = False
        if update_baseline:
            self._baseline_store.save(key, result.deduped_findings, commit=commit)
            baseline_updated = True

        return PipelineResult(
            ok=True,
            status="passed" if gate.passed else "failed",
            exit_code=gate.exit_code,
            target=target,
            job_id=job.job_id,
            scanners=scanners,
            summary=self._summary(result),
            attack_chains=len(result.attack_chains),
            diff=diff,
            gate=gate,
            findings=result.deduped_findings,
            baseline_updated=baseline_updated,
        )

    # -- steps -------------------------------------------------------------

    def _default_scanners(self, active: bool = False) -> list[str]:
        from ..exposure import EXPOSURE_SCANNER
        from ..jsrecon import JSRECON_SCANNER
        from ..scanners import blanket_scanners

        # blanket_scanners() already drops adapters needing special input (schemathesis).
        # Active-only scanners (e.g. Dalfox XSS) send payloads, so they join the set
        # only in the active profile; the passive default stays prod-safe.
        installed = [
            s.name for s in blanket_scanners()
            if active or not s.active_only
        ]
        return installed + [DISCOVERY_SCANNER, JSRECON_SCANNER, EXPOSURE_SCANNER]

    @staticmethod
    def _scanner_options(active: bool) -> dict[str, dict]:
        """Per-scanner kwargs for the selected profile.

        Passive (default) sends no payloads. The active profile turns on nuclei
        ``-dast`` so the built-but-otherwise-dormant injection classes (SQLi, LFI,
        XXE, reflected XSS/SSRF) actually fire against authorized/staging targets.
        """
        if not active:
            return {}
        return {"nuclei": {"dast": True, "severity": "medium,high,critical"}}

    async def _await_job(self, job_id: str):
        """Poll until the background job reaches a terminal state (bounded)."""
        deadline = time.monotonic() + self._settings.scan_timeout + 30
        while time.monotonic() < deadline:
            job = self._job_manager.get(job_id)
            if job is not None and job.status in (JobStatus.DONE, JobStatus.FAILED):
                return job
            await asyncio.sleep(0.05)
        return self._job_manager.get(job_id)

    async def _maybe_access_control(self, job) -> None:
        emap = self._job_manager.get_endpoint_map(job.job_id)
        if emap is None or not self._role_manager.list_roles():
            return
        try:
            report = await self._access_control_agent.run(
                emap, timeout=self._settings.scan_timeout
            )
            self._job_manager.set_access_control_report(job.job_id, report)
        except Exception as exc:  # never let one stage break the pipeline
            logger.warning("Pipeline: access-control stage failed: %s", exc)

    async def _maybe_active_engines(self, job, active: bool) -> None:
        """Active profile: fire the role/surface-driven engines that are otherwise
        reachable only as MCP tools — the BOLA ownership-oracle and SSRF→cloud-metadata.

        Both are read-only (GET); their findings are appended to the job as scanner
        results so they flow through verify → correlate → gate like any other source.
        BOLA needs one authenticated account (lowest-privilege gives the strongest
        ownership oracle); SSRF runs as that role, or anonymously if none exist.
        Each stage is isolated so one failure never breaks the pipeline.
        """
        if not active:
            return
        from ..models import ScannerResult, ScannerStatus
        from ..surface import combined_endpoint_map

        emap = combined_endpoint_map(self._job_manager, job.job_id, job)
        if emap is None:
            return
        roles = self._role_manager.list_roles()
        role = min(roles, key=self._role_manager.privilege_of) if roles else None
        get_urls = [
            e.examples[0] for e in emap.endpoints
            if e.method.upper() == "GET" and e.examples
        ]

        if role and get_urls:
            try:
                from ..bola import BolaAgent

                report = await BolaAgent(self._role_manager, self._settings.bola_config()).run(
                    job.job_id, role, get_urls, emap.base_url,
                    timeout=self._settings.scan_timeout,
                )
                if report.findings:
                    job.results.append(ScannerResult(
                        scanner="bola", category="access-control",
                        status=ScannerStatus.DONE, findings=list(report.findings),
                    ))
            except Exception as exc:  # never let one stage break the pipeline
                logger.warning("Pipeline: BOLA stage failed: %s", exc)

        try:
            from ..ssrf_metadata import SsrfMetadataScanner, url_param_candidates

            candidates: list[tuple[str, str]] = []
            for e in emap.endpoints:
                if e.method.upper() != "GET" or not e.examples:
                    continue
                for param in url_param_candidates(e.examples[0]):
                    candidates.append((e.examples[0], param))
            if candidates:
                result = await SsrfMetadataScanner(self._role_manager).run(
                    job.job_id, emap.base_url, candidates,
                    role=role or "anonymous", timeout=self._settings.scan_timeout,
                )
                if result.findings:
                    job.results.append(ScannerResult(
                        scanner="ssrf_metadata", category="ssrf",
                        status=ScannerStatus.DONE, findings=list(result.findings),
                    ))
        except Exception as exc:
            logger.warning("Pipeline: SSRF stage failed: %s", exc)

        try:
            from ..csrf import CsrfScanner

            csrf = await CsrfScanner().run(
                job.job_id, job.target, timeout=self._settings.scan_timeout
            )
            if csrf.findings:
                job.results.append(ScannerResult(
                    scanner="csrf", category="access-control",
                    status=ScannerStatus.DONE, findings=list(csrf.findings),
                ))
        except Exception as exc:
            logger.warning("Pipeline: CSRF stage failed: %s", exc)

        # GraphQL introspection (read-only) — only if a /graphql endpoint surfaced.
        gql_endpoint = next(
            (e.examples[0] if e.examples else emap.base_url.rstrip("/") + e.path_template
             for e in emap.endpoints
             if "graphql" in (e.path_template + " " + " ".join(e.examples)).lower()),
            None,
        )
        if gql_endpoint:
            try:
                from ..graphql_scan import GraphqlConfig, GraphqlScanner

                gql = await GraphqlScanner(self._role_manager, GraphqlConfig()).run(
                    job.job_id, job.target, gql_endpoint, role or "anonymous"
                )
                if gql.findings:
                    job.results.append(ScannerResult(
                        scanner="graphql", category="api",
                        status=ScannerStatus.DONE, findings=list(gql.findings),
                    ))
            except Exception as exc:
                logger.warning("Pipeline: GraphQL stage failed: %s", exc)

    async def _maybe_verify(self, job, active: bool = False) -> None:
        core = job.all_findings()
        ac_report = self._job_manager.get_access_control_report(job.job_id)
        ac_findings = ac_report.findings if ac_report else []
        if not core and not ac_findings:
            return
        try:
            report = await self._verifier.verify(
                job.job_id, job.target, core, ac_findings,
                timeout=self._settings.scan_timeout, active=active,
            )
            self._job_manager.set_verification_report(job.job_id, report)
        except Exception as exc:
            logger.warning("Pipeline: verification stage failed: %s", exc)

    @staticmethod
    def _summary(result) -> dict:
        sev: dict[str, int] = {}
        status: dict[str, int] = {}
        for f in result.deduped_findings:
            sev[f.severity.value] = sev.get(f.severity.value, 0) + 1
            status[f.status] = status.get(f.status, 0) + 1
        return {
            "total_findings": len(result.deduped_findings),
            "by_severity": sev,
            "by_status": status,
            "attack_chains": len(result.attack_chains),
        }
