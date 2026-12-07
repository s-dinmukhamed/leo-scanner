"""Microservice surface discovery.

Chain:
  JS bundles → subdomain extraction → WAF-bypass check →
  OpenAPI/AsyncAPI probe → unauthenticated endpoint classifier → findings.

Finds WAF-bypassed internal microservices, exposed API docs, unauth write
endpoints, and internal infrastructure disclosure (Kafka brokers, internal
URLs embedded in specs).
"""

from .models import (
    MICROSERVICE_SURFACE_SCANNER,
    MicroserviceSurfaceConfig,
    MicroserviceSurfaceResult,
    SubdomainHit,
    UnauthEndpoint,
)
from .probe import MicroserviceSurfaceProber

__all__ = [
    "MICROSERVICE_SURFACE_SCANNER",
    "MicroserviceSurfaceConfig",
    "MicroserviceSurfaceProber",
    "MicroserviceSurfaceResult",
    "SubdomainHit",
    "UnauthEndpoint",
]
