"""The release gate: decide pass/fail (and the exit code) from a diff."""

from __future__ import annotations

from ..models import Severity
from .models import DiffResult, GateOffender, GateResult

# Exit codes (documented contract for CI systems).
EXIT_PASS = 0
EXIT_GATE_FAILED = 1
EXIT_ERROR = 2


def apply_gate(
    diff: DiffResult,
    gate_severity: str = "high",
    confirmed_only: bool = False,
    fail_without_baseline: bool = False,
) -> GateResult:
    """Fail the gate when NEW findings reach ``gate_severity`` or above.

    Args:
        diff: the current-vs-baseline diff.
        gate_severity: minimum severity of a *new* finding that fails the gate.
        confirmed_only: if true, only confirmed/potential findings can fail it.
        fail_without_baseline: if false (default), the first run (no baseline) is
            informational and always passes — establish a baseline, then gate.
    """
    try:
        threshold = Severity(gate_severity.lower()).rank
    except ValueError:
        gate_severity, threshold = "high", Severity.HIGH.rank

    if not diff.had_baseline and not fail_without_baseline:
        return GateResult(
            passed=True,
            threshold=gate_severity,
            confirmed_only=confirmed_only,
            exit_code=EXIT_PASS,
            reason=(
                "No baseline found — gate is informational on the first run. "
                "Save a baseline (--update-baseline) so future runs gate on new findings."
            ),
        )

    offenders = [
        f
        for f in diff.new
        if f.severity.rank >= threshold
        and (not confirmed_only or f.status in ("confirmed", "potential"))
    ]
    passed = not offenders
    return GateResult(
        passed=passed,
        threshold=gate_severity,
        confirmed_only=confirmed_only,
        exit_code=EXIT_PASS if passed else EXIT_GATE_FAILED,
        offending=[
            GateOffender(
                fingerprint=f.fingerprint,
                name=f.name,
                severity=f.severity,
                status=f.status,
                endpoint=f.endpoint,
            )
            for f in offenders
        ],
        reason=(
            f"{len(offenders)} new finding(s) at or above '{gate_severity}'"
            if offenders
            else f"No new findings at or above '{gate_severity}'."
        ),
    )
