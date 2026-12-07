"""Pydantic models and config for the verification layer."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Severity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class VerificationStatus(str, Enum):
    """Classification of a finding after a safe re-check."""

    CONFIRMED = "confirmed"            # reproduced by a safe read-only check
    POTENTIAL = "potential"           # plausible, not safely auto-verifiable
    FALSE_POSITIVE = "false_positive"  # could not be reproduced / disproven


class VerifiedFinding(BaseModel):
    """A source finding plus its verification verdict."""

    finding_id: str = Field(description="Id/fingerprint of the source finding.")
    source: str = Field(description="Where it came from: nuclei / ffuf / access_control.")
    title: str
    kind: str = Field(description="Category or access-control type.")
    severity: Severity
    endpoint: Optional[str] = None
    method: str = "GET"
    status: VerificationStatus
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(description="Why this classification was assigned.")
    checks: list[str] = Field(
        default_factory=list, description="The safe checks performed (evidence)."
    )
    involved_principals: Optional[list[str]] = None


class VerificationStats(BaseModel):
    """Coverage / cost statistics for a verification run."""

    total: int = 0
    confirmed: int = 0
    potential: int = 0
    false_positive: int = 0
    requests_made: int = 0
    truncated: bool = False
    duration_s: float = 0.0


class VerificationReport(BaseModel):
    """Verification result for a job, with confirmed and potential kept apart."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=_utcnow)
    confirmed: list[VerifiedFinding] = Field(default_factory=list)
    potential: list[VerifiedFinding] = Field(default_factory=list)
    false_positives: list[VerifiedFinding] = Field(default_factory=list)
    stats: VerificationStats = Field(default_factory=VerificationStats)


class VerifyConfig(BaseModel):
    """Bounds for the verification layer."""

    max_requests: int = Field(default=300, ge=1, description="Total re-probe budget.")
    request_timeout: float = Field(default=10.0, gt=0)
    total_timeout: int = Field(default=300, ge=1)
    similarity_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    max_compare_bytes: int = Field(default=20000, ge=0)
