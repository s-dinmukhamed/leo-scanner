"""Recon feedback loop — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) iterated recon → findings → new
surface until it stopped yielding hosts. This stub preserves the public surface
so the standalone tool and the recon stage import and run, but it performs one
no-op pass and reports nothing.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


async def _stage_recon_loop(*args: Any, **kwargs: Any) -> tuple[list, dict]:
    """Recon-loop deep-scan stage. Stub: ``([], stats)``."""
    stub_warn("recon_loop", "recon feedback loop disabled")
    return [], {"ok": True, "skipped": "stub", "findings": 0}


async def recon_feedback_loop(*args: Any, **kwargs: Any) -> tuple[list, dict]:
    """Standalone recon feedback loop. Stub: ``([], stats)``."""
    stub_warn("recon_loop", "recon feedback loop disabled")
    return [], {"ok": True, "skipped": "stub", "findings": 0}
