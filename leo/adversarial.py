"""Adversarial re-verification — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) re-probed high/critical findings
from independent vantages and refuted any that did not reproduce. This stub keeps
the public surface so ``ultrascan`` imports and runs; it re-probes nothing and
refutes nothing (findings are stamped as checked, never dropped), which is the
documented safe default ("stamp, don't drop").
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from ._recon_stub import stub_warn
from .models import Severity

#: Severities this re-verification considers (high and above).
_HIGH = frozenset({Severity.HIGH, Severity.CRITICAL})


def make_reprobe() -> Callable[..., Awaitable[Any]]:
    """Build a re-probe callable. Stub: an async no-op returning ``None``."""
    async def _reprobe(*args: Any, **kwargs: Any) -> Any:
        return None
    return _reprobe


async def adversarial_verify(findings: Any, probe: Any, *, quorum: int = 1,
                             vantages: Any = None) -> dict:
    """Re-verify ``findings``. Stub: all checked, none refuted."""
    stub_warn("adversarial", "adversarial re-verification disabled (stamp, don't drop)")
    try:
        checked = len(list(findings))
    except Exception:
        checked = 0
    return {"checked": checked, "refuted": []}
