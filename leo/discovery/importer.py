"""Import collector observations into the canonical per-job endpoint map.

Adapters normalize their output to the existing ``Endpoint`` model and call
``JobManager.import_observations``. This keeps future traffic adapters (including
Burp MCP) on the same persistence path without introducing a second result store.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone

from .models import DiscoveryStats, Endpoint, EndpointMap, merge_endpoints


def merge_observations(
    current: EndpointMap | None,
    incoming: EndpointMap | Iterable[Endpoint],
    *,
    job_id: str,
    target: str,
) -> EndpointMap:
    """Deterministically merge normalized observations, preserving all fields."""
    if isinstance(incoming, EndpointMap):
        if incoming.job_id and incoming.job_id != job_id:
            raise ValueError("observation map belongs to a different job")
        rows = incoming.endpoints
    else:
        rows = list(incoming)
    old = current.endpoints if current else []
    base_url = current.base_url if current else (incoming.base_url if isinstance(incoming, EndpointMap) else target)
    endpoints = merge_endpoints([*old, *rows], base_url=base_url)
    principals = set(current.principals if current else [])
    if isinstance(incoming, EndpointMap):
        principals.update(incoming.principals)
    if not principals:
        principals.add("anonymous")
    stats = DiscoveryStats(
        total_endpoints=len(endpoints),
        total_requests=max(
            current.stats.total_requests if current else 0,
            incoming.stats.total_requests if isinstance(incoming, EndpointMap) else 0,
        ),
        requests_by_principal={
            principal: max(
                (current.stats.requests_by_principal if current else {}).get(principal, 0),
                (incoming.stats.requests_by_principal
                 if isinstance(incoming, EndpointMap) else {}).get(principal, 0),
            )
            for principal in (
                (current.stats.requests_by_principal if current else {}).keys()
                | (incoming.stats.requests_by_principal
                   if isinstance(incoming, EndpointMap) else {}).keys()
            )
        },
        failed_roles=sorted(set(current.stats.failed_roles if current else [])
                            | set(incoming.stats.failed_roles
                                  if isinstance(incoming, EndpointMap) else [])),
        truncated=(current.stats.truncated if current else False)
        or (incoming.stats.truncated if isinstance(incoming, EndpointMap) else False),
        blocked_actions=[dict(row) for row in sorted(
            {
                tuple(sorted(row.items()))
                for row in [
                    *(current.stats.blocked_actions if current else []),
                    *(incoming.stats.blocked_actions
                      if isinstance(incoming, EndpointMap) else []),
                ]
            }
        )],
        duration_s=max(
            current.stats.duration_s if current else 0.0,
            incoming.stats.duration_s if isinstance(incoming, EndpointMap) else 0.0,
        ),
    )
    return EndpointMap(
        job_id=job_id,
        target=current.target if current else target,
        base_url=base_url,
        created_at=current.created_at if current else (
            incoming.created_at if isinstance(incoming, EndpointMap)
            else datetime.now(timezone.utc)
        ),
        principals=sorted(principals),
        endpoints=endpoints,
        stats=stats,
    )
