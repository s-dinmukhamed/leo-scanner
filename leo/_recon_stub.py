"""Shared helpers for reconstruction stubs.

Several ``leo.*`` engine modules were lost in the tibex→leo rebrand (see
``docs/MISSING_MODULES.md``). This module backs the *honest* stubs that let the
package import and scan without those features: a stub never pretends to have run
a check. It logs a one-time warning and returns an empty, well-shaped result so
the pipeline degrades gracefully instead of crashing a whole deep-scan stage.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("leo.stub")

_warned: set[str] = set()


def stub_warn(module: str, detail: str = "") -> None:
    """Log exactly once that ``module`` is a reconstruction stub, not real logic."""
    if module in _warned:
        return
    _warned.add(module)
    msg = f"leo.{module} is a reconstruction stub — feature not implemented"
    if detail:
        msg += f" ({detail})"
    logger.warning("%s. See docs/MISSING_MODULES.md.", msg)


class StubResult:
    """Empty, well-shaped result mimicking a scanner report.

    Exposes the attributes deep-scan stages read off a scanner result
    (``findings``, ``stats``, ``endpoints_tested``, ``requests``) so a stubbed
    scanner integrates without special-casing at the call site.
    """

    def __init__(self, module: str = "") -> None:
        self.findings: list[Any] = []
        self.stats: dict[str, Any] = {"ok": True, "skipped": "stub", "findings": 0}
        self.endpoints_tested: int = 0
        self.requests: int = 0
        if module:
            self.stats["stub_module"] = module
