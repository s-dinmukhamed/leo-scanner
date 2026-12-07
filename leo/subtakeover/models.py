"""Models and the fingerprint contract for the subdomain-takeover engine."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding


class TakeoverVerdict(str, Enum):
    """How a subdomain was judged."""

    VULNERABLE = "vulnerable"        # a claimable-service "unclaimed" fingerprint matched
    DANGLING = "dangling"            # CNAME points at a claimable service whose target is NXDOMAIN
    NOT_APPLICABLE = "n_a"           # no third-party CNAME / not claimable


@dataclass(frozen=True)
class Fingerprint:
    """One known takeoverable third-party service.

    A subdomain is *claimable* when its CNAME chain matches one of ``cnames`` AND
    either the service body carries one of ``bodies`` (the "unclaimed resource"
    page) or — for services that 404 on an unregistered name — the CNAME target
    itself fails to resolve (``nxdomain_vulnerable``).
    """

    service: str
    #: Substrings that identify the service inside a CNAME target (lowercased).
    cnames: tuple[str, ...]
    #: Response-body markers a *claimable* (unregistered) resource returns.
    bodies: tuple[str, ...] = ()
    #: Claimable when the CNAME target NXDOMAINs (S3/Heroku/GitHub-style).
    nxdomain_vulnerable: bool = False


class TakeoverConfig(BaseModel):
    """Bounds for a takeover sweep (read-only; every probe is a benign GET)."""

    max_hosts: int = Field(default=50, ge=1)
    request_timeout: float = Field(default=10.0, gt=0)
    user_agent: str = "vulnscan-subtakeover/1.0"


class TakeoverResult(BaseModel):
    """Outcome of a takeover sweep over a target + its discovered subdomains."""

    job_id: str
    target: str
    findings: list[Finding] = Field(default_factory=list)
    checked: int = 0
    skipped_reason: Optional[str] = None
