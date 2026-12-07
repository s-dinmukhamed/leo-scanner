"""CVE / advisory intelligence — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) matched fingerprinted components to
CVEs and pulled disclosed-report / advisory intel. This stub preserves the public
surface so the standalone tool imports and runs, but it fetches no intel and
matches nothing. (:func:`fingerprint_with_llm` is intentionally LLM-free here.)
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


async def fetch_gitlab_disclosed_reports(*args: Any, **kwargs: Any) -> list:
    stub_warn("cve_intel", "disclosed-report intel disabled")
    return []


async def fetch_recent_advisories(*args: Any, **kwargs: Any) -> list:
    stub_warn("cve_intel", "advisory feed disabled")
    return []


def fingerprint_with_llm(*args: Any, **kwargs: Any) -> Any:
    """LLM component fingerprint. Stub: ``None`` (no LLM, no guess)."""
    return None


def match_cve(*args: Any, **kwargs: Any) -> list:
    """Match a component to known CVEs. Stub: none."""
    return []


async def check_exploit_db(*args: Any, **kwargs: Any) -> list:
    """Look up public exploits. Stub: none."""
    return []
