"""Account auto-provisioning — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) discovered a signup endpoint and
minted live throwaway accounts (for horizontal-BOLA / behind-login coverage),
routing verification mail through a sink. This stub preserves
:class:`ProvisionConfig` / :class:`Provisioner` so the deep-scan helper imports
and runs, but it provisions nothing and reports an empty result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ._recon_stub import stub_warn


@dataclass
class ProvisionConfig:
    """Config for auto-provisioning (defaults = a no-op in the stub)."""

    mailsink_mail_domain: str = ""
    max_attempts: int = 0


@dataclass
class ProvisionReport:
    """Result of a provisioning attempt. Stub: nothing provisioned."""

    provisioned: bool = False
    accounts: list[Any] = field(default_factory=list)
    summary: str = "auto-provisioning stub — no account created"
    note: str = ""
    ok: bool = True
    signup_url: str | None = None
    attempted: bool = False


class Provisioner:
    """Stub provisioner: discovers nothing, creates no account."""

    def __init__(self, role_manager: Any = None, config: ProvisionConfig | None = None,
                 mailsink: Any = None) -> None:
        self.role_manager = role_manager
        self.config = config or ProvisionConfig()
        self.mailsink = mailsink

    async def run(self, job_id: str, target: str, candidate_urls: Any = None) -> ProvisionReport:
        stub_warn("provisioner", "account auto-provisioning disabled")
        return ProvisionReport()
