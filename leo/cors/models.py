"""Models and config for the CORS misconfiguration check.

A misconfigured CORS policy lets a malicious origin read authenticated responses
cross-site. The decisive case is ``Access-Control-Allow-Origin`` *reflecting* an
attacker-supplied ``Origin`` together with ``Access-Control-Allow-Credentials: true``
— any website the victim visits can then read their private data. This engine
detects that read-only: it sends a benign GET carrying a probe ``Origin`` and
inspects the response's CORS headers. No authenticated request is forged.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from ..models import Finding


class CorsVerdict(str, Enum):
    """The kind of CORS misconfiguration found (most→least severe)."""

    REFLECTED_WITH_CREDS = "reflected_origin_with_credentials"   # any origin reads creds'd data
    NULL_WITH_CREDS = "null_origin_with_credentials"             # null is trivially forgeable
    WILDCARD_WITH_CREDS = "wildcard_with_credentials"            # ACAO:* + ACAC:true (invalid/leaky)
    REFLECTED_NO_CREDS = "reflected_origin_no_credentials"       # arbitrary origin, no creds
    SECURE = "secure"


class CorsConfig(BaseModel):
    """Bounds for the CORS probe."""

    request_timeout: float = Field(default=10.0, gt=0)
    #: An attacker-controlled origin the server must NOT reflect/allow.
    probe_origin: str = "https://vulnscan-cors-probe.example"


class CorsResult(BaseModel):
    """Output of a CORS misconfiguration check."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    verdict: CorsVerdict = CorsVerdict.SECURE
    skipped_reason: Optional[str] = None
