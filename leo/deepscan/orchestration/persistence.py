"""Shared result persistence for early recon and detector stages."""

from __future__ import annotations

import logging
from typing import Callable, TYPE_CHECKING

from ...models import Finding, ScannerResult, ScannerStatus

if TYPE_CHECKING:
    from ...auth import RoleManager
    from ...models import ScanJob

logger = logging.getLogger("leo.deepscan")


def persist_early(*, job: ScanJob, scanner: str, category: str,
                  findings: list[Finding], summary: str,
                  deep_findings: list[object],
                  replace_results: Callable[[ScanJob, str, ScannerResult], None],
                  scanner_result: type[ScannerResult],
                  scanner_status: type[ScannerStatus]) -> None:
    """Persist surface-expansion findings without detector-stage side effects."""
    if findings:
        replace_results(
            job, scanner,
            scanner_result(
                scanner=scanner, category=category, status=scanner_status.DONE,
                findings=findings, summary=summary,
            ),
        )
    deep_findings.extend(findings)


def persist_stage(*, job: ScanJob, role_manager: RoleManager, scanner: str,
                  category: str, findings: list[Finding], summary: str,
                  deep_findings: list[object],
                  replace_results: Callable[[ScanJob, str, ScannerResult], None],
                  scanner_result: type[ScannerResult],
                  scanner_status: type[ScannerStatus]) -> None:
    """Persist findings and best-effort generate exploits, preserving stage semantics."""
    if findings:
        replace_results(
            job, scanner,
            scanner_result(
                scanner=scanner, category=category, status=scanner_status.DONE,
                findings=findings, summary=summary,
            ),
        )
        try:
            from ..auto_exploit import auto_write_exploits
            auto_write_exploits(job, role_manager, findings)
        except Exception:
            logger.exception("auto_exploit: hook failed for stage %s", scanner)
    deep_findings.extend(findings)
