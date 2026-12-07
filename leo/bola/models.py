"""Models and config for the BOLA ownership-oracle engine."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding


class BolaConfig(BaseModel):
    """Bounds and thresholds for a BOLA scan."""

    max_endpoints: int = Field(default=150, ge=1)
    max_requests: int = Field(default=200, ge=1)
    request_timeout: float = Field(default=12.0, gt=0)
    total_timeout: int = Field(default=240, ge=1)
    max_records_inspect: int = Field(default=25, ge=1, description="Records inspected per response.")
    big_total_threshold: int = Field(
        default=1000, ge=1,
        description="A paginated totalElements above this => 'global ledger' signal.",
    )
    max_body_bytes: int = Field(default=500_000, ge=1)


class BolaReport(BaseModel):
    """Result of a BOLA scan for one authenticated principal."""

    job_id: str
    target: str
    role: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    identity_fields: list[str] = Field(default_factory=list, description="Which identity values were known (masked).")
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
