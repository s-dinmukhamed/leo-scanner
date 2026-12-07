"""Endpoint discovery.

A role-aware crawler that walks an authorized target as each configured role
(plus, optionally, an anonymous principal), builds a normalized map of endpoints
— URL template, HTTP method, query/body parameters — and records which roles
actually reach each one (accessible / forbidden / not-found). The result is an
:class:`~leo.discovery.models.EndpointMap` tied to a ``job_id``.

It builds directly on the authenticated-scanning module: logins, session reuse
and auto-refresh all come from :class:`~leo.auth.RoleManager`.
"""

from .crawler import Crawler
from .models import (
    AccessResult,
    DiscoveryConfig,
    EndpointComparison,
    EndpointContract,
    EndpointObservation,
    Endpoint,
    EndpointMap,
    Param,
    ParamLocation,
    RoleAccess,
    endpoint_key,
    merge_endpoint,
    merge_endpoints,
)
from .importer import merge_observations

#: Pseudo-scanner name used to request discovery in ``start_scan``.
DISCOVERY_SCANNER = "discovery"

__all__ = [
    "Crawler",
    "AccessResult",
    "DiscoveryConfig",
    "EndpointComparison",
    "EndpointContract",
    "EndpointObservation",
    "Endpoint",
    "EndpointMap",
    "Param",
    "ParamLocation",
    "RoleAccess",
    "endpoint_key",
    "merge_endpoint",
    "merge_endpoints",
    "merge_observations",
    "DISCOVERY_SCANNER",
]
