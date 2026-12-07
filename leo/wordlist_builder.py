"""Target-specific wordlist builder — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) mined the crawl surface for
target-specific tokens to seed brute-force. This stub preserves
:func:`build_target_wordlist` so callers import and run, but it returns an empty
wordlist (callers fall back to their default lists).
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


def build_target_wordlist(*args: Any, **kwargs: Any) -> list[str]:
    """Build a target-specific wordlist. Stub: empty."""
    stub_warn("wordlist_builder", "target wordlist mining disabled")
    return []
