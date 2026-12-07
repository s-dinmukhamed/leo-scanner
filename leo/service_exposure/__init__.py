"""Service/infra exposure: content-verified probing of non-HTTP network services.

Public surface:
  * :class:`NetworkScanConfig` — scope + safety bounds (allowlist hosts/ports, rate-limit).
  * :class:`ServiceExposureChecker` — the engine.
  * :class:`ServiceTransport` / :class:`LiveServiceTransport` / :class:`MockServiceTransport`.

The naabu port-recon adapter lives in ``scanners/naabu.py`` (a BaseScanner like the
other tool adapters).
"""

from .checker import ServiceExposureChecker
from .models import (
    DEFAULT_PORTS,
    NetworkScanConfig,
    OpenService,
    ProbeOutcome,
    RawResponse,
    ServiceExposureResult,
    ServiceVerdict,
)
from .transport import LiveServiceTransport, MockServiceTransport, ServiceTransport

SERVICE_EXPOSURE_SCANNER = "service_exposure"

__all__ = [
    "ServiceExposureChecker",
    "NetworkScanConfig",
    "ServiceExposureResult",
    "ServiceVerdict",
    "ProbeOutcome",
    "RawResponse",
    "OpenService",
    "DEFAULT_PORTS",
    "ServiceTransport",
    "LiveServiceTransport",
    "MockServiceTransport",
    "SERVICE_EXPOSURE_SCANNER",
]
