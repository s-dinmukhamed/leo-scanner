"""Throwaway identity generator for auth / registration probes.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). Mints a random,
clearly-synthetic username / email / password for registration and auth-flow
stages (two accounts for horizontal BOLA, control identities, header probes).

Emails default to the ``.invalid`` reserved TLD (RFC 2606) so a stray probe can
never deliver to a real inbox; pass ``mail_domain`` to target a catch-all mail
sink (e.g. a Mailpit domain) when the flow needs a deliverable verification link.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass


@dataclass
class FakeIdentity:
    """A synthetic account identity."""

    username: str
    email: str
    password: str


def _token(n: int, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fake_identity(mail_domain: str = "example.invalid") -> FakeIdentity:
    """Return a fresh random :class:`FakeIdentity`.

    ``mail_domain`` sets the email domain (default a non-deliverable ``.invalid``
    domain). The password is 16 chars mixing case, digits and a symbol so it clears
    common complexity policies.
    """
    handle = "leo_" + _token(10)
    domain = (mail_domain or "example.invalid").strip().lstrip("@") or "example.invalid"
    pwd = (
        secrets.choice(string.ascii_uppercase)
        + secrets.choice(string.ascii_lowercase)
        + secrets.choice(string.digits)
        + secrets.choice("!@#$%^&*")
        + _token(12, string.ascii_letters + string.digits)
    )
    return FakeIdentity(username=handle, email=f"{handle}@{domain}", password=pwd)
