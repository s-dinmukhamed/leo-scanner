"""Diff a current run against a baseline: what's new, fixed, unchanged."""

from __future__ import annotations

from typing import Optional

from ..models import CorrelatedFinding
from .models import Baseline, DiffResult


def compute_diff(
    baseline: Optional[Baseline], current: list[CorrelatedFinding]
) -> DiffResult:
    """Compare ``current`` findings against ``baseline`` by fingerprint.

    * **new** — findings present now but not in the baseline (the deploy's
      regressions).
    * **fixed** — baseline findings no longer present.
    * **unchanged** — present in both.

    When there is no baseline, every current finding is "new" and ``had_baseline``
    is ``False`` (callers/gates treat the first run specially).
    """
    base_fps = baseline.fingerprints if baseline else set()
    current_by_fp = {f.fingerprint: f for f in current}

    new = [f for fp, f in current_by_fp.items() if fp not in base_fps]
    unchanged = sum(1 for fp in current_by_fp if fp in base_fps)
    fixed = (
        [bf for bf in baseline.findings if bf.fingerprint not in current_by_fp]
        if baseline
        else []
    )

    return DiffResult(
        had_baseline=baseline is not None,
        baseline_commit=baseline.commit if baseline else None,
        new=new,
        fixed=fixed,
        unchanged=unchanged,
    )
