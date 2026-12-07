"""Models and config for the GraphQL BOLA replay engine."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding


class GraphQLBolaConfig(BaseModel):
    """Bounds for a GraphQL cross-principal replay."""

    max_links: int = Field(default=50, ge=1, description="Producer→consumer links to test.")
    max_ids_per_link: int = Field(default=10, ge=1, description="Captured ids replayed per link.")
    max_requests: int = Field(default=200, ge=1)
    request_timeout: float = Field(default=12.0, gt=0)
    total_timeout: int = Field(default=240, ge=1)
    max_body_bytes: int = Field(default=500_000, ge=1)


class GraphQLBolaReport(BaseModel):
    """Result of a GraphQL BOLA replay between two principals."""

    job_id: str
    target: str
    principal_a: str
    principal_b: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
