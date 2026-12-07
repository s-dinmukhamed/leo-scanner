"""Static code scanning (SAST) — reconstruction stub.

The real runner (``docs/MISSING_MODULES.md``) drove a SAST pass (semgrep et al.)
over a local checkout. This stub preserves :class:`CodeScanRunner` so the
``cli_analysis`` path imports and runs, but it scans nothing and finds nothing.
"""

from __future__ import annotations

from typing import Any

from .._recon_stub import StubResult, stub_warn
from .models import CodeScanConfig

__all__ = ["CodeScanRunner", "CodeScanConfig"]


class CodeScanRunner:
    """Stub SAST runner: no scan performed."""

    def __init__(self, config: CodeScanConfig | None = None) -> None:
        self.config = config or CodeScanConfig()

    async def run(self, path: str, *args: Any, **kwargs: Any) -> StubResult:
        stub_warn("codescan", "SAST pass disabled")
        return StubResult("codescan")
