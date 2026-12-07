"""Models and config for mass-assignment on update endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

from ..models import Finding


class MassAssignConfig(BaseModel):
    """How to drive an update endpoint to test for mass-assignment privesc."""

    update_url: str = Field(description="Profile/object update endpoint (PATCH/PUT).")
    update_method: Literal["PATCH", "PUT", "POST"] = "PATCH"
    profile_url: str = Field(description="Endpoint that reflects the caller's own object.")
    marker_field: str = Field(default="isAdmin", description="Field that, if set, proves escalation.")
    marker_admin_value: object = True
    base_body: dict = Field(default_factory=dict, description="Valid update fields to include.")
    smuggle_fields: list[str] = Field(
        default_factory=lambda: [
            "isAdmin", "is_admin", "admin", "role", "isadmin", "privileged",
            "is_staff", "is_superuser", "superuser", "staff",
        ]
    )
    # Generic value-reflection probes: smuggle ``field: sentinel``; if the object reflects
    # the sentinel back, client input bound to that attribute. Confirms numeric/string
    # mass-assignment that a boolean privilege check misses — money/credit balances
    # ("назначать баланс"), plan/subscription tier, verification flags, role strings.
    value_probes: dict[str, object] = Field(
        default_factory=lambda: {
            "balance": 133713371337, "wallet": 133713371337, "credit": 133713371337,
            "credits": 133713371337, "money": 133713371337, "points": 133713371337,
            "bonus": 133713371337, "amount": 133713371337,
            "role": "admin", "plan": "enterprise", "subscription": "premium", "tier": "premium",
            "verified": True, "is_verified": True, "email_verified": True, "premium": True,
        }
    )
    # Privileged endpoints to probe for a BEHAVIORAL confirm when the smuggled flag is
    # not reflected back through ``profile_url`` (the un-echoed ``isAdmin`` blind spot):
    # baseline-denied (401/403) before the smuggle, then reachable (2xx) after = the
    # mutation took effect even though no readable field echoes it.
    behavioral_probe_urls: list[str] = Field(default_factory=list)
    fmt: Literal["json", "form"] = "json"
    request_timeout: float = Field(default=10.0, gt=0)
    active: bool = Field(default=False, description="This engine writes; requires active.")
    staging: bool = False

    @property
    def active_enabled(self) -> bool:
        return self.active and self.staging is True


class MassAssignResult(BaseModel):
    """Output of a mass-assignment-on-update scan."""

    job_id: str
    target: str
    role: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    skipped_reason: Optional[str] = None
    stats: dict = Field(default_factory=dict)
