"""Pydantic models and config for the CI/CD pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from ..models import CorrelatedFinding, Severity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BaselineFinding(BaseModel):
    """Minimal record of a finding stored in a baseline (for diffing)."""

    fingerprint: str
    name: str
    severity: Severity
    status: str = "unverified"
    endpoint: Optional[str] = None
    source: str = ""
    priority_score: float = 0.0


class Baseline(BaseModel):
    """A saved set of findings to diff future runs against."""

    key: str
    saved_at: datetime = Field(default_factory=_utcnow)
    commit: Optional[str] = None
    findings: list[BaselineFinding] = Field(default_factory=list)

    @property
    def fingerprints(self) -> set[str]:
        return {f.fingerprint for f in self.findings}


class DiffResult(BaseModel):
    """The difference between a current run and a baseline."""

    had_baseline: bool
    baseline_commit: Optional[str] = None
    new: list[CorrelatedFinding] = Field(
        default_factory=list, description="Findings present now but not in the baseline."
    )
    fixed: list[BaselineFinding] = Field(
        default_factory=list, description="Baseline findings no longer present."
    )
    unchanged: int = 0


class GateOffender(BaseModel):
    """A new finding that breached the release gate."""

    fingerprint: str
    name: str
    severity: Severity
    status: str
    endpoint: Optional[str] = None


class GateResult(BaseModel):
    """The release-gate verdict and the exit code it implies."""

    passed: bool
    threshold: str = Field(description="Minimum severity that fails the gate.")
    confirmed_only: bool = False
    exit_code: int
    offending: list[GateOffender] = Field(default_factory=list)
    reason: str


class PipelineConfig(BaseModel):
    """Configuration for a pipeline run."""

    baseline_dir: Path = Path(".vulnscan_baselines")
    gate_severity: str = "high"
    gate_confirmed_only: bool = False
    fail_without_baseline: bool = False


class PipelineResult(BaseModel):
    """The full machine-readable outcome of a pipeline run."""

    ok: bool
    status: str = Field(description="passed | failed | error")
    exit_code: int
    target: str
    job_id: Optional[str] = None
    scanners: list[str] = Field(default_factory=list)
    summary: dict = Field(default_factory=dict)
    attack_chains: int = 0
    diff: Optional[DiffResult] = None
    gate: Optional[GateResult] = None
    findings: list[CorrelatedFinding] = Field(default_factory=list)
    baseline_updated: bool = False
    error: Optional[str] = None
