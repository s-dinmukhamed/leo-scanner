"""ASN vhost hunting — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) enumerated an owner's ASN IP ranges
and brute-forced virtual hosts on them (finds admin panels / APIs on bare IPs
behind a CDN). This stub preserves :func:`hunt_vhosts_on_asn` so callers import
and run, but it probes nothing and finds no vhosts.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


async def hunt_vhosts_on_asn(*args: Any, **kwargs: Any) -> list:
    """Hunt virtual hosts across an owner's ASN ranges. Stub: none."""
    stub_warn("asn_vhost_hunter", "ASN vhost hunt disabled")
    return []
