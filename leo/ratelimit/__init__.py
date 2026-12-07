"""Rate-limit probing — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) measured per-endpoint rate limits
(brute-force / enumeration / OTP surfaces). This stub preserves the public
surface so the detector and infra tool import and run, but it sends no bursts and
reports no targets.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .._recon_stub import StubResult, stub_warn

__all__ = ["RateLimitTarget", "ratelimit_targets", "scan_rate_limits"]


@dataclass
class RateLimitTarget:
    """A single endpoint to probe for rate limiting."""

    url: str
    method: str = "GET"
    sensitive: bool = False


def ratelimit_targets(*args: Any, **kwargs: Any) -> list[RateLimitTarget]:
    """Select endpoints worth rate-limit testing. Stub: none."""
    return []


async def scan_rate_limits(*args: Any, **kwargs: Any) -> StubResult:
    """Probe rate limits. Stub: no bursts, no findings."""
    stub_warn("ratelimit", "rate-limit burst probe disabled")
    return StubResult("ratelimit")
