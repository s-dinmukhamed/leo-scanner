"""Pydantic models and config for the access-control agent."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Severity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AccessControlType(str, Enum):
    """The kind of broken-access-control issue."""

    VERTICAL = "vertical"      # lower-privilege principal reaches a privileged endpoint
    HORIZONTAL = "horizontal"  # a principal reaches another principal's object
    IDOR = "idor"              # object reachable by direct reference across principals
    BFLA = "bfla"              # a privileged FUNCTION invoked by a lower-privilege role


class AccessControlFinding(BaseModel):
    """One potential broken-access-control issue.

    These are *potential* by construction — the dedicated verification stage
    confirms them. The indicators are deliberately minimal (status, length,
    similarity); no other principal's content is ever stored.
    """

    id: str
    type: AccessControlType
    severity: Severity
    method: str
    endpoint: str = Field(description="Normalized path template, e.g. '/users/{id}'.")
    url_tested: str = Field(description="Concrete URL probed (indicator only).")
    accessing_principal: str = Field(
        description="Principal that obtained access it should not have."
    )
    privileged_principal: Optional[str] = Field(
        default=None, description="A principal legitimately expected to have access."
    )
    involved_principals: list[str] = Field(default_factory=list)
    expected: str = Field(description="What a correct app should have returned.")
    observed_status: int
    observed_length: int
    baseline_status: Optional[int] = None
    similarity: Optional[float] = Field(
        default=None, description="Body similarity to the owner's response (0..1)."
    )
    canary_confirmed: bool = Field(
        default=False,
        description="True when a peer's response contained the victim's unique canary "
        "marker — a decisive, zero-FP confirmation of cross-user data access.",
    )
    canary_marker: Optional[str] = Field(
        default=None, description="The matched victim canary (masked) that proves the leak."
    )
    confidence: float = Field(
        ge=0.0, le=1.0, description="Preliminary confidence; verification refines it."
    )
    indicator: str = Field(description="Short evidence note — never raw content.")
    description: str
    recommendation: str


class AccessControlStats(BaseModel):
    """Coverage / cost statistics for one access-control run."""

    endpoints_tested: int = 0
    requests_made: int = 0
    truncated: bool = False
    duration_s: float = 0.0
    by_type: dict[str, int] = Field(default_factory=dict)


class AccessControlReport(BaseModel):
    """Full access-control result for a job."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=_utcnow)
    principals: list[str] = Field(default_factory=list)
    findings: list[AccessControlFinding] = Field(default_factory=list)
    stats: AccessControlStats = Field(default_factory=AccessControlStats)


class AccessControlConfig(BaseModel):
    """Bounds and toggles for the access-control agent."""

    max_endpoints: int = Field(default=100, ge=1, description="Endpoints to test.")
    max_requests: int = Field(default=400, ge=1, description="Total request budget.")
    max_candidates_per_endpoint: int = Field(default=6, ge=1)
    request_timeout: float = Field(default=10.0, gt=0)
    total_timeout: int = Field(default=300, ge=1)
    include_anonymous: bool = Field(default=True)
    id_neighbor_probe: bool = Field(
        default=True, description="Also try id±1 when no cross-role id is known."
    )
    canary_markers: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Per-principal unique markers (planted by provisioner or supplied). "
        "If a peer's response contains another principal's marker, IDOR is confirmed "
        "decisively (zero false positives) instead of relying on body similarity.",
    )
    similarity_threshold: float = Field(
        default=0.85, ge=0.0, le=1.0,
        description="Body similarity above which two responses are 'the same object'.",
    )
    max_compare_bytes: int = Field(
        default=20000, ge=0, description="Bytes of body hashed/compared (then discarded)."
    )
