"""Recursive subdomain brute-force — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) brute-forced deeper subdomain
labels (sub.sub.apex) wildcard-aware. This stub preserves
:func:`recursive_subdomain_brute` so the standalone tool and recon stage import
and run, but it resolves nothing and discovers no hosts.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


async def recursive_subdomain_brute(apex: str = "", known_hosts: Any = None,
                                    wordlist: Any = None, max_depth: int = 4,
                                    **kwargs: Any) -> list[str]:
    """Recursively brute-force subdomains. Stub: no new hosts."""
    stub_warn("recursive_subdomain", "recursive brute-force disabled")
    return []
