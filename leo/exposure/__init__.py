"""Critical-exposure engine: unauthenticated sweep for high-signal, pre-auth
disclosures (exposed ``.git`` / ``.env`` / secrets, Spring Actuator, phpinfo,
server-status, DB dumps and the like).

Public surface:
  * :data:`EXPOSURE_SCANNER` — the in-process pseudo-scanner id used by the job
    manager and scan profiles (mirrors ``DISCOVERY_SCANNER`` / ``JSRECON_SCANNER``).
  * :class:`ExposureChecker` — the engine; ``run(job_id, target, timeout)``.
  * :class:`ExposureConfig` / :class:`ExposureResult` — its config and result.
  * :data:`SIGNATURES` — the disclosure catalogue (also the verification oracle).
"""
from __future__ import annotations

#: Scanner id for the critical-exposure engine.
EXPOSURE_SCANNER = "exposure"

from .checker import ExposureChecker  # noqa: E402  (must follow EXPOSURE_SCANNER)
from .models import ExposureConfig, ExposureResult  # noqa: E402
from .signatures import SIGNATURES, ExposureSignature  # noqa: E402

__all__ = [
    "EXPOSURE_SCANNER",
    "ExposureChecker",
    "ExposureConfig",
    "ExposureResult",
    "ExposureSignature",
    "SIGNATURES",
]
