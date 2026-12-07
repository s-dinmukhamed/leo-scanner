"""Models and config for the GraphQL engine."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding


class GraphqlConfig(BaseModel):
    """Bounds for a GraphQL scan."""

    request_timeout: float = Field(default=10.0, gt=0)
    batch_size: int = Field(default=10, ge=2, le=50, description="Aliases/ops in the batching probe.")
    active: bool = Field(default=False, description="Run the active batching probe.")
    staging: bool = False
    clairvoyance_max_fields: int = Field(
        default=40, ge=1, le=500,
        description="Cap on schema field names recovered via field-suggestion when introspection is off.")

    @property
    def active_enabled(self) -> bool:
        """The batching probe (an amplified request) is allowed only on staging."""
        return self.active and self.staging is True


class GraphqlResult(BaseModel):
    """Output of a GraphQL scan."""

    job_id: str
    target: str
    endpoint: str
    role: str = "anonymous"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    is_graphql: bool = False
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
