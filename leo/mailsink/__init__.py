"""Catch-all mail sink (verification-email capture) — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) connected to a Mailpit / mail.tm
sink to read signup verification links during auto-provisioning. This stub keeps
the public surface so the identity-resolution path imports and runs:
:func:`build_mailsink_client` returns ``None`` (sink disabled) so provisioning
simply proceeds without a deliverable inbox.
"""

from __future__ import annotations

from typing import Any, Optional

from .._recon_stub import stub_warn
from .models import MailSinkConfig

__all__ = ["MailSinkConfig", "build_mailsink_client", "mailpit_reachable", "MailSinkClient"]


class MailSinkClient:
    """Stub mail-sink client (never constructed by the stub builder)."""

    def __init__(self, config: MailSinkConfig) -> None:
        self.config = config

    async def get_mail_domain(self) -> str:
        return self.config.mail_domain or "example.invalid"


def build_mailsink_client(config: MailSinkConfig) -> Optional[MailSinkClient]:
    """Build a mail-sink client. Stub: returns ``None`` (sink disabled)."""
    stub_warn("mailsink", "mail sink disabled — provisioning runs without an inbox")
    return None


async def mailpit_reachable(config: MailSinkConfig) -> bool:
    """Whether the Mailpit sink is reachable. Stub: always ``False``."""
    return False
