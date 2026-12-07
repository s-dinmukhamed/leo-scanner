"""Models for JWT auditing."""

from __future__ import annotations

from pydantic import BaseModel, Field

from ..models import Finding


class JwtAuditReport(BaseModel):
    """Result of auditing the configured roles' JWTs."""

    audited_roles: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
