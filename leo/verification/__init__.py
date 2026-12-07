"""Safe finding verification — the false-positive killer.

Every finding (from Nuclei, ffuf, or the access-control agent) is re-checked with
a safe, **read-only, idempotent** probe that confirms whether the issue is real
*without exploiting it*. Each finding is classified ``confirmed`` / ``potential`` /
``false_positive`` with a confidence score and a plain-language explanation, so a
security team can focus on what's real instead of triaging scanner noise.

Verification never changes server state: probes are GET-only, allowlist/same-host
bounded, and no response content is stored — only indicators (status, length,
header presence, similarity).
"""

from .models import (
    VerificationReport,
    VerificationStatus,
    VerifiedFinding,
    VerifyConfig,
)
from .verifier import Verifier

__all__ = [
    "Verifier",
    "VerificationReport",
    "VerificationStatus",
    "VerifiedFinding",
    "VerifyConfig",
]
