"""Preparation and per-run shared state for the deep-scan orchestrator."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TYPE_CHECKING

from ...resilience import BanSentinel
from ..oracle_hook import make_hook
from .contracts import ProgressCallback, SeverityCounter, StageTable

if TYPE_CHECKING:
    from ...auth import RoleManager
    from ...config import Settings
    from ...discovery.models import EndpointMap
    from ...job_manager import JobManager
    from ...models import ScanJob

logger = logging.getLogger("leo.deepscan")


@dataclass
class DeepScanContext:
    job: ScanJob
    job_manager: JobManager
    role_manager: RoleManager
    settings: Settings
    endpoint_map: EndpointMap
    timeout: int
    work_dir: Path
    on_progress: ProgressCallback | None
    stages: StageTable = field(default_factory=dict)
    # Access-control reports can contribute their own finding model.
    deep_findings: list[object] = field(default_factory=list)
    ban_sentinel: BanSentinel = field(default_factory=BanSentinel)
    deadline: float | None = None

    def emit_progress(self, count_by_severity: SeverityCounter) -> None:
        if self.on_progress is None:
            return
        try:
            self.on_progress({
                "ok": True,
                "ran": True,
                "partial": True,
                "stages": dict(self.stages),
                "severity": count_by_severity(self.deep_findings),
                "total_findings": len(self.deep_findings),
            })
        except Exception:
            logger.exception("deep_scan: on_progress callback failed for %s", self.job.job_id)

    def past_deadline(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline


def prepare_deep_scan(
    *, job: ScanJob, job_manager: JobManager, role_manager: RoleManager,
    settings: Settings, on_progress: ProgressCallback | None,
    combined_endpoint_map: Callable[[JobManager, str, ScanJob], EndpointMap | None],
    collect_attacker_own_ids: Callable[[RoleManager], list[str]],
    apply_platform_fp: Callable[[ScanJob, list[str]], dict[str, Any] | None],
) -> tuple[DeepScanContext | None, dict[str, Any] | None]:
    """Build shared pass state, install the response hook and fingerprint cached data.

    A missing attack surface keeps the established successful/no-run return value.
    Platform fingerprinting remains best-effort and never aborts preparation.
    """
    endpoint_map = combined_endpoint_map(job_manager, job.job_id, job)
    if endpoint_map is None:
        return None, {
            "ok": True,
            "ran": False,
            "note": (
                "No attack surface for this job — run a scan including discovery / "
                "katana / jsrecon before deep_scan."
            ),
            "stages": {},
        }

    context = DeepScanContext(
        job=job,
        job_manager=job_manager,
        role_manager=role_manager,
        settings=settings,
        endpoint_map=endpoint_map,
        timeout=settings.scan_timeout,
        work_dir=settings.work_dir / job.job_id,
        on_progress=on_progress,
    )
    own_ids = collect_attacker_own_ids(role_manager)
    role_manager.set_response_hook(
        make_hook(job, own_ids=own_ids, sentinel=context.ban_sentinel)
    )

    try:
        blobs: list[str] = [job.target]
        for endpoint in endpoint_map.endpoints:
            blobs.append(endpoint.path_template or "")
            blobs.extend(endpoint.examples or [])
        js_recon = job_manager.get_js_recon(job.job_id)
        if js_recon is not None:
            blobs.append(js_recon.base_url or "")
            blobs.extend(js_recon.routes or [])
            blobs.extend(js_recon.bundles_analyzed or [])
            for item in getattr(js_recon, "self_doc_endpoints", []) or []:
                blobs.append(getattr(item, "url", "") or "")
            for item in getattr(js_recon, "api_methods", []) or []:
                blobs.append(getattr(item, "endpoint", "") or "")
            for item in getattr(js_recon, "secrets", []) or []:
                blobs.append(getattr(item, "pattern", "") or "")
        for result in job.results:
            for finding in result.findings:
                if finding.endpoint:
                    blobs.append(finding.endpoint)
                if finding.host:
                    blobs.append(finding.host)
        detection = apply_platform_fp(job, blobs)
        if detection:
            context.stages["platform_fingerprint"] = {
                "ok": True,
                "platform": detection["platform"],
                "confidence": detection["confidence"],
                "fingerprints": detection["fingerprints"],
            }
            logger.info(
                "deep_scan: platform fingerprint %s (%s) — %s",
                detection["platform"], detection["confidence"],
                ",".join(detection["fingerprints"]),
            )
    except Exception:
        logger.exception("deep_scan: platform fingerprint failed for %s", job.job_id)

    budget = int(getattr(settings, "deep_scan_budget", 0) or 0)
    context.deadline = time.monotonic() + budget if budget else None
    return context, None
