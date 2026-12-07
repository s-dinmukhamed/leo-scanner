"""Cross-identity read-back oracle — the write-class proof primitive.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). A 2xx on a write
(PUT/PATCH/DELETE/POST to another user's object) is acknowledgement, not proof:
queues, silent rejects and no-ops all return 200. This module turns "the server
accepted it" into "an INDEPENDENT identity observed the effect":

* :func:`classify_readback` — does a re-read show the write took?
  DELETE → the object is gone (404/410); PUT/PATCH/POST → a planted marker is
  reflected in the body.
* :func:`confirm_cross_identity` — a second configured identity re-reads the URL
  and classifies. Returns :class:`ReadbackResult`.
* :func:`confirm_credited_cross_identity` — an observer re-reads an order/payment
  status URL and checks whether it flipped to a credited state vs a baseline.
* :func:`pick_observer` — choose an identity that is NOT the attacker.

Never raises for a caller that awaits it directly — but the deep-scan call sites
already wrap it in try/except, so a transport error there degrades to "not
confirmed" (the finding stays HIGH), never a crash.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger("leo.readback")

#: Tokens that signal a credited / completed money-or-state change on a status read.
_CREDITED_TOKENS = (
    "paid", "approved", "completed", "complete", "success", "succeeded",
    "active", "confirmed", "settled", "credited", "fulfilled", "shipped",
)


@dataclass
class ReadbackResult:
    """Outcome of a cross-identity read-back.

    ``confirmed`` is the only load-bearing field: True = an independent identity
    observed the effect (CONFIRMED). ``degraded`` marks the single-identity case
    (no independent observer available → caps at HIGH). ``observer`` names the
    identity that re-read; ``note`` is a human-readable one-liner for the finding.
    """

    confirmed: bool
    observer: Optional[str] = None
    note: Optional[str] = None
    degraded: bool = False


def classify_readback(method: str, status: int, body: str, markers: Any = None) -> bool:
    """True when a re-read proves the ``method`` write/visibility took effect.

    * DELETE → ``status`` is 404/410 (object gone for the re-reader).
    * GET/PUT/PATCH/POST → one of ``markers`` is reflected in ``body``.

    With no markers and a non-DELETE method this returns False: a bare 2xx
    re-read is not proof.
    """
    m = (method or "GET").upper()
    body = body or ""
    if m == "DELETE":
        return status in (404, 410)
    if markers:
        low = body.lower()
        for mk in markers:
            mk = (str(mk) or "").strip().lower()
            if mk and mk in low:
                return True
    return False


def pick_observer(roles: Any, attacker: Optional[str]) -> Optional[str]:
    """Pick a configured identity that is not ``attacker``.

    Prefers an identity that has registered canary markers (its private data is
    known, so a reflected marker is decisive). Returns the role name, or ``None``
    when no independent identity is configured.
    """
    try:
        role_names = list(roles.list_roles())
    except Exception:
        return None
    try:
        canary_owners = set(roles.canaries().keys())
    except Exception:
        canary_owners = set()
    for r in role_names:
        if r != attacker and r in canary_owners:
            return r
    for r in role_names:
        if r != attacker:
            return r
    return None


def _markers_for(roles: Any, attacker: Optional[str]) -> list[str]:
    """Canary markers belonging to principals other than the attacker."""
    try:
        canaries = roles.canaries()
    except Exception:
        return []
    out: list[str] = []
    for principal, markers in canaries.items():
        if principal == attacker:
            continue
        out.extend(m for m in markers if m)
    return out


async def confirm_cross_identity(
    roles: Any,
    url: str,
    method: str,
    attacker: Optional[str] = None,
    timeout: float = 10.0,
) -> ReadbackResult:
    """Have an independent identity re-read ``url`` and classify the effect."""
    observer = pick_observer(roles, attacker)
    if observer is None:
        return ReadbackResult(
            confirmed=False,
            observer=None,
            note="single-identity-degraded: no independent observer configured",
            degraded=True,
        )
    markers = _markers_for(roles, attacker)
    resp = await roles.request_as(
        observer, "GET", url, timeout=timeout, follow_redirects=False
    )
    status = getattr(resp, "status_code", 0)
    confirmed = classify_readback(method, status, getattr(resp, "text", "") or "", markers)
    if confirmed and (method or "").upper() == "DELETE":
        note = f"independent identity '{observer}' got HTTP {status} — object gone after DELETE"
    elif confirmed:
        note = f"independent identity '{observer}' re-read the planted marker (HTTP {status})"
    else:
        note = f"independent identity '{observer}' did not observe the effect (HTTP {status})"
    return ReadbackResult(confirmed=confirmed, observer=observer, note=note, degraded=False)


async def confirm_credited_cross_identity(
    roles: Any,
    status_url: str,
    attacker: Optional[str] = None,
    before_body: str = "",
    timeout: float = 10.0,
) -> Optional[ReadbackResult]:
    """Observer re-reads an order/payment status URL; detect a credited flip.

    Returns ``None`` when no independent observer is configured (the caller then
    falls back to the plain confirmed/unconfirmed finding).
    """
    observer = pick_observer(roles, attacker)
    if observer is None:
        return None
    resp = await roles.request_as(
        observer, "GET", status_url, timeout=timeout, follow_redirects=False
    )
    status = getattr(resp, "status_code", 0)
    after = getattr(resp, "text", "") or ""
    if not (200 <= status < 300):
        return ReadbackResult(
            confirmed=False, observer=observer,
            note=f"status read as '{observer}' returned HTTP {status}", degraded=False,
        )
    changed = after.strip() != (before_body or "").strip()
    low = after.lower()
    credited = changed and any(tok in low for tok in _CREDITED_TOKENS)
    note = (
        f"independent identity '{observer}' saw a credited state change on the status read"
        if credited else
        f"no credited change observed by '{observer}' (HTTP {status})"
    )
    return ReadbackResult(confirmed=credited, observer=observer, note=note, degraded=False)
