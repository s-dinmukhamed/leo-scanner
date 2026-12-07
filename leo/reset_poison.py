"""Password-reset poisoning probe — reconstruction stub.

The real scanner (``docs/MISSING_MODULES.md``) requested a reset with a spoofed
``Host`` / ``X-Forwarded-Host`` and confirmed the poisoned link via an OAST
callback (attacker-controlled reset token). This stub preserves the public
surface (:class:`ResetPoisonConfig`, :class:`ResetPoisonScanner`) so the
auth-flow stage imports and runs, but it sends no reset and returns no findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ._recon_stub import StubResult, stub_warn


@dataclass
class ResetPoisonConfig:
    """Config for the reset-poisoning probe."""

    reset_url: str = ""
    account_email: str = ""
    timeout: float = 10.0


class ResetPoisonScanner:
    """Stub scanner: sends no reset, finds nothing. See module docstring."""

    def __init__(self, role_manager: Any = None, oast_client: Any = None,
                 config: Optional[ResetPoisonConfig] = None) -> None:
        self.role_manager = role_manager
        self.oast_client = oast_client
        self.config = config or ResetPoisonConfig()

    async def run(self, *args: Any, **kwargs: Any) -> StubResult:
        stub_warn("reset_poison", "host-header reset poisoning probe disabled")
        return StubResult("reset_poison")
