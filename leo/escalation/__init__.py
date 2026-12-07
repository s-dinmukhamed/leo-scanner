"""Privilege-escalation chain engine — reconstruction stub.

The real engine (lost in the rebrand, see ``docs/MISSING_MODULES.md``) drove
multi-rung unauth escalation: seed → probe admin API / open datastore / auth
bypass → mass-dump. This stub preserves the public types the escalation stage
imports (:class:`ProbeResp`, :class:`Seed`, :class:`ChainResult`,
:class:`EscalationEngine`) so the package imports and the stage runs, but
:meth:`EscalationEngine.escalate` finds no chain (empty result) instead of
fabricating one. Replace with real rung logic to restore the feature.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .._recon_stub import stub_warn

__all__ = ["ProbeResp", "Seed", "Rung", "ChainResult", "EscalationEngine", "EscalationExecutor"]


@dataclass
class ProbeResp:
    """One probe response: HTTP status, body text and the URL probed."""

    status: int
    body: str
    url: str


@dataclass
class Rung:
    """One confirmed step of an escalation chain."""

    url: str
    status: int


@dataclass
class Seed:
    """Entry point for an escalation attempt (opaque kwargs accepted)."""

    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


@dataclass
class ChainResult:
    """Outcome of an escalation attempt. Stub default: an empty, unproven chain."""

    rungs: list[Rung] = field(default_factory=list)
    probes_fired: int = 0
    worst_outcome: str = "none"
    is_massdump: bool = False
    reached_worst_outcome: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "rungs": [{"url": r.url, "status": r.status} for r in self.rungs],
            "probes_fired": self.probes_fired,
            "worst_outcome": self.worst_outcome,
            "is_massdump": self.is_massdump,
            "reached_worst_outcome": self.reached_worst_outcome,
        }


class EscalationExecutor:  # pragma: no cover - placeholder; stages subclass their own
    """Placeholder transport the real engine drove. Stages define their own."""

    async def read(self, url: str) -> Optional[ProbeResp]:
        return None

    async def write(self, url: str, method: str, body: Any, headers: dict) -> Optional[ProbeResp]:
        return None


class EscalationEngine:
    """Stub engine: never finds a chain. See module docstring."""

    def __init__(self, *, massdump_k: int = 10, **_: Any) -> None:
        self.massdump_k = massdump_k

    async def escalate(self, seed: Seed, executor: Any, deadline: Any = None) -> ChainResult:
        stub_warn("escalation", "escalate() returns an empty chain")
        return ChainResult()
