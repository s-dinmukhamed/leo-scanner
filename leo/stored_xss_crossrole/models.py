"""Cross-role stored XSS (Phase 3.1).

Role A writes a string field (name, title, chat message, avatar URL). Role B
(higher-privilege — admin/teacher/support) later views an object containing
that field, rendered as HTML. If role A's input is not escaped, role A's
payload executes in role B's browser — session/cookie theft.

The payload is an ``<img onerror>``/``<svg onload>`` pointing at our OAST
collector encoding ``document.cookie``; role B's headless render triggering a
callback is decisive proof — the browser actually executed it, not a guess
from a response body.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding


class XssFieldTarget(BaseModel):
    """One write-endpoint + field to probe with an XSS payload."""

    write_url: str
    write_method: str = "POST"
    field: str  # e.g. "name", "title", "avatarImage"
    base_body: dict = Field(default_factory=dict)  # other required fields
    fmt: str = "json"  # "json" | "form"


class XssViewTarget(BaseModel):
    """One page role B visits that might render role A's object."""

    view_url: str  # e.g. https://app/admin/projects
    # If set, role A performs a side-effect (e.g. call-teacher) BEFORE role B's
    # render, so the object becomes visible to role B (some objects aren't
    # visible to the higher role until explicitly surfaced).
    trigger_url: Optional[str] = None
    trigger_method: str = "POST"
    trigger_body: dict = Field(default_factory=dict)


class StoredXssCrossRoleConfig(BaseModel):
    """Full probe plan: field targets x view targets, across 2 roles."""

    writer_role: str  # lower-privilege role (e.g. "prov_a" / student)
    viewer_role: str  # higher-privilege role (e.g. "prov_admin" / teacher)
    fields: list[XssFieldTarget] = Field(default_factory=list)
    views: list[XssViewTarget] = Field(default_factory=list)
    dom_wait_time: int = Field(default=8, gt=0, description="Seconds katana waits after "
                                                             "load for the payload to fire.")
    oast_wait_s: float = Field(default=2.0, gt=0, description="Extra settle time before "
                                                               "polling the collector.")
    request_timeout: float = Field(default=10.0, gt=0)
    katana_timeout: int = Field(default=60, gt=0)
    # Writes content visible to another role — same active+staging gate as massassign.
    active: bool = False
    staging: bool = False

    @property
    def active_enabled(self) -> bool:
        return self.active and self.staging


class StoredXssCrossRoleResult(BaseModel):
    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    skipped_reason: Optional[str] = None
    stats: dict = Field(default_factory=dict)
