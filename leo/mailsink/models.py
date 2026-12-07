"""Config model for :mod:`leo.mailsink` (reconstruction stub)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class MailSinkConfig:
    """Mail-sink config. ``provider`` selects the backend (mailpit / mailtm)."""

    provider: str = "mailpit"
    base_url: str = ""
    mail_domain: str = ""
    api_key: str = ""
