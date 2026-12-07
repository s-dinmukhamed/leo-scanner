"""BOLA / broken object-level authorization detection with an ownership oracle.

The most common — and most damaging — API bug is an endpoint that returns data
that doesn't belong to the caller (the classic "GET /payments returns *everyone's*
payments"). Unlike horizontal IDOR, this needs **only one account**: log in, learn
who you are, then check whether the records each endpoint returns actually belong
to you. If they don't, that's a broken-authorization finding.

Read-only (GET), and it records only the *fact* of the leak (counts, masked sample,
which owner-fields differed) — never the exposed PII.
"""

from .agent import BolaAgent
from .models import BolaConfig, BolaReport

__all__ = ["BolaAgent", "BolaConfig", "BolaReport"]
