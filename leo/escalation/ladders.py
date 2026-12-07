"""Escalation probe ladders — reconstruction stub data.

Path/probe hints the escalation engine fires once an unauth foothold is found.
Representative, in-scope-safe GET paths; the engine that consumes them is a stub
(see :mod:`leo.escalation`), so these drive no live probes until it is restored.
"""

from __future__ import annotations

#: Admin / management API paths worth probing for unauth access after a foothold.
_ADMIN_API_PROBES: list[str] = [
    "/api/admin/users",
    "/api/admin/users?page=1",
    "/api/v1/admin/users",
    "/api/users?role=admin",
    "/admin/api/users",
    "/api/admin/settings",
    "/api/admin/stats",
    "/api/internal/users",
    "/actuator/env",
    "/actuator/heapdump",
]

#: Open-datastore / data-export endpoints an unauth escalation tries to mass-read.
_OPEN_DATASTORE_PROBES: list[str] = [
    "/api/export",
    "/api/export/users",
    "/api/dump",
    "/api/v1/users?limit=1000",
    "/_search",
    "/_all/_search",
    "/api/backup",
    "/api/reports/export",
]
