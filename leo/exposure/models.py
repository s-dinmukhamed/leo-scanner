"""Pydantic models for the critical-exposure engine.

The exposure engine is an unauthenticated HTTP sweep for high-signal, pre-auth
disclosures: exposed VCS metadata (``.git``), environment/secret files
(``.env``), framework management surfaces (Spring Actuator), info-leak endpoints
(``phpinfo``, ``server-status``) and the like. ``ExposureChecker`` consumes an
``ExposureConfig`` and returns an ``ExposureResult``.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from ..models import Finding


class ExposureConfig(BaseModel):
    """Scope and safety bounds for one exposure sweep.

    ``max_requests`` is a hard ceiling on probes issued per target so the sweep
    can never run away on a large signature set, and ``total_timeout`` bounds the
    whole run while ``request_timeout`` bounds each GET.
    """

    max_requests: int = Field(default=300, ge=1)
    request_timeout: float = Field(default=10.0, gt=0)
    total_timeout: int = Field(default=180, ge=1)
    concurrency: int = Field(default=12, ge=1, le=64)
    verify_tls: bool = Field(default=False)
    user_agent: str = Field(default="Mozilla/5.0 (compatible; leo-exposure/1.0)")


class ExposureResult(BaseModel):
    """Outcome of one exposure sweep: the findings plus run statistics.

    ``stats`` carries at least ``requests`` (probes issued); the job manager reads
    it for the scanner summary line.
    """

    target: str = ""
    findings: list[Finding] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)
