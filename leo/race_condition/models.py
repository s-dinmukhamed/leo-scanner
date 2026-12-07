"""Models and config for the race-condition / TOCTOU engine.

A limited-use action (redeem a one-per-user promo, debit a balance, book the last
seat) enforces its limit with a check-then-act that is safe sequentially but not
under concurrency: fire N identical requests at once and the check passes N times
before any of them commits, so the limit is overrun. This is the one "business-
logic" bug class that is actually automatable — the invariant ("this must succeed
at most once") is checkable without understanding the domain, by comparing the
app's sequential enforcement against its concurrent behaviour.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from ..models import Finding


class RaceConditionConfig(BaseModel):
    """How to drive one limited-use action and test it for a concurrency overrun."""

    url: str = Field(description="The limited-use action endpoint (redeem/debit/book/claim).")
    method: Literal["POST", "PUT", "PATCH", "DELETE", "GET"] = "POST"
    body: dict = Field(default_factory=dict, description="Valid request body for the action.")
    fmt: Literal["json", "form"] = "json"
    concurrency: int = Field(default=20, ge=2, le=200,
                             description="How many identical requests to fire at once.")
    request_timeout: float = Field(default=15.0, gt=0)
    # A response counts as "the action was applied" when its status is in this set
    # AND its body carries no rejection marker (see _REJECT_MARKERS in the engine).
    success_statuses: tuple[int, ...] = (200, 201, 202, 204)
    # Writes/consumes a limited resource → same active+staging gate as the other
    # write-class engines. Off by default so a read-only pass never fires a burst.
    active: bool = False
    staging: bool = False

    @property
    def active_enabled(self) -> bool:
        return self.active and self.staging


class RaceConditionResult(BaseModel):
    """Outcome of a race-condition probe."""

    job_id: str
    target: str
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
    skipped_reason: Optional[str] = None
