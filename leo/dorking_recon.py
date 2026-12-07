"""Search-engine dorking recon — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) ran multi-engine dork queries to
surface indexed URLs / hosts. :func:`multi_engine_dork` is a stub (no live
queries); :func:`_urls_to_hosts` is real (pure URL→host extraction).
"""

from __future__ import annotations

from typing import Any, Iterable
from urllib.parse import urlparse

from ._recon_stub import stub_warn


async def multi_engine_dork(*args: Any, **kwargs: Any) -> list[str]:
    """Run dork queries across engines. Stub: no URLs."""
    stub_warn("dorking_recon", "search-engine dorking disabled")
    return []


def _urls_to_hosts(urls: Iterable[str]) -> list[str]:
    """Extract distinct hostnames from URLs (order-stable)."""
    out: list[str] = []
    seen: set[str] = set()
    for u in urls or ():
        host = (urlparse(u).hostname or "").lower()
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out
