"""Models and config for hidden-parameter discovery."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding


class ParamMinerConfig(BaseModel):
    """Bounds for parameter mining."""

    chunk_size: int = Field(default=20, ge=1, description="Params probed per request.")
    max_requests_per_endpoint: int = Field(default=60, ge=1)
    max_endpoints: int = Field(default=60, ge=1)
    request_timeout: float = Field(default=12.0, gt=0)
    total_timeout: int = Field(default=240, ge=1)
    min_length_tolerance: int = Field(default=24, ge=0)


class EndpointParams(BaseModel):
    """Parameters discovered on one endpoint."""

    url: str
    discovered: list[str] = Field(default_factory=list)
    interesting: list[str] = Field(default_factory=list, description="IDOR/privilege-relevant params.")
    method: str = "GET"


class ParamMinerResult(BaseModel):
    """Result of mining a set of endpoints for hidden parameters."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    endpoints: list[EndpointParams] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
