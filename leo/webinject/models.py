"""Models and config for the SSTI/LFI injection engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding


class WebInjectConfig(BaseModel):
    """Bounds for an SSTI/LFI sweep (ACTIVE — sends payloads; staging/authorized only)."""

    max_urls: int = Field(default=15, ge=1)
    max_params_per_url: int = Field(default=4, ge=1)
    request_timeout: float = Field(default=10.0, gt=0)
    max_requests: int = Field(default=500, ge=1)
    total_timeout: int = Field(default=240, ge=1)


class WebInjectResult(BaseModel):
    """Output of an SSTI/LFI sweep."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    requests: int = 0
    urls_tested: int = 0
    skipped_reason: Optional[str] = None
