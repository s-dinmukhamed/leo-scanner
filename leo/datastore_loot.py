"""Open-datastore looting — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) connected to an unauthenticated
Redis / Elasticsearch / MongoDB / PostgreSQL and read keys/records to turn an
"exposed port" into a CONFIRMED critical (dumped data = proof). This stub keeps
the public surface so the infra tool and service-exposure stage import and run,
but it performs no connection and reports nothing looted.

Replace :func:`loot_service` with a real read-only probe (via the shared
``service_exposure`` transport) to restore the feature.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from ._recon_stub import stub_warn
from .models import Finding, Severity

#: Datastore kinds the real looter supports.
LOOT_KINDS = ("redis", "elasticsearch", "mongodb", "postgresql")

#: Per-kind metadata: (scheme, noun, unit, title, remediation).
_LOOT_META: dict[str, tuple[str, str, str, str, str]] = {
    "redis": ("redis", "keys", "keys", "Redis", "Require AUTH / bind to localhost / enable protected-mode."),
    "elasticsearch": ("http", "indices", "docs", "Elasticsearch", "Enable security (auth + TLS); never expose 9200 publicly."),
    "mongodb": ("mongodb", "collections", "docs", "MongoDB", "Enable authorization; bind to a private interface."),
    "postgresql": ("postgresql", "tables", "rows", "PostgreSQL", "Require a password; restrict pg_hba.conf / network access."),
}


@dataclass
class LootResult:
    """Outcome of a datastore loot attempt. Stub default: reachable=False, nothing read."""

    reachable: bool = False
    protected: bool = False
    looted: bool = False
    honeypot: bool = False
    dbsize: int = 0
    version: str | None = None
    sample_keys: list[Any] = field(default_factory=list)


def build_loot_finding(kind: str, host: str, port: int, loot: LootResult) -> Finding:
    """Build a CONFIRMED-critical Finding from a successful loot (stub: minimal shell)."""
    scheme, noun, unit, title, remediation = _LOOT_META.get(
        kind, ("tcp", "entries", "entries", kind, "Restrict network access.")
    )
    return Finding(
        scanner="datastore_loot",
        category="datastore",
        target=f"{host}:{port}",
        host=host,
        endpoint=f"{scheme}://{host}:{port}",
        name=f"Unauthenticated {title} read at {host}:{port}",
        description=f"Unauthenticated {title} exposed {loot.dbsize} {unit} at {host}:{port}.",
        severity=Severity.CRITICAL,
        remediation=remediation,
        tags=["datastore", "exposure", kind],
    )


async def loot_service(transport: Any, kind: str, host: str, port: int, timeout: float = 8.0) -> LootResult:
    """Attempt a read-only loot of ``kind`` at ``host:port``. Stub: nothing looted."""
    stub_warn("datastore_loot", "connection/dump disabled")
    return LootResult()


async def loot_exposed(transport: Any, findings: Iterable[Any]) -> list[Finding]:
    """Loot every EXPOSED-datastore finding. Stub: returns no new findings."""
    stub_warn("datastore_loot", "loot_exposed disabled")
    return []


async def loot_port_keyed(*args: Any, **kwargs: Any) -> list[Finding]:
    """Port-keyed loot for datastores with no banner. Stub: no findings."""
    stub_warn("datastore_loot", "loot_port_keyed disabled")
    return []
