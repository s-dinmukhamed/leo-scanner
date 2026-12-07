"""Canary markers — the victim-specific oracle for cross-user data access.

A *canary* is a unique, per-principal string that lives in that principal's private
data (planted by the ``provisioner`` at account setup, or simply the account's own
unique identifier such as its signup email/username). It turns IDOR/BOLA confirmation
from a *similarity heuristic* into a **decisive, zero-false-positive oracle**:

    if principal B's response to an object contains principal A's canary,
    then B is reading A's private data — confirmed cross-user access (IDOR).

This is strictly stronger than "two responses look alike": a public page that is
identical for everyone (a classic false positive) contains *no one's* canary, so it is
never flagged. Only the actual leak of A's distinctive marker into B's view confirms.

Pure and dependency-free — fully unit-testable.
"""

from __future__ import annotations

import re
import uuid
from typing import Any, Optional

#: Prefix for planted canaries; long + unique so it never collides with real app data.
CANARY_PREFIX = "vulnscan-canary"

#: Markers shorter than this are ignored — they'd risk matching incidental substrings.
MIN_MARKER_LEN = 6

#: Field names that carry an object's identifier (for the id-echo oracle / create-BOLA).
ID_KEYS = ("id", "_id", "uuid", "guid", "slug", "pk", "objectid", "object_id")

#: Response envelopes a single object is commonly wrapped in.
_ID_ENVELOPES = ("data", "result", "item", "object")


def extract_object_id(data: Any, headers: Optional[dict] = None) -> Optional[str]:
    """Pull an object's identifier out of a parsed JSON body (or a ``Location`` header).

    Shared by the create-BOLA canary flow (id of the object we just created) and the
    id-echo BOLA oracle (id echoed in a fetched object). Unwraps one ``data``/``result``
    envelope, then returns the first :data:`ID_KEYS` field; falls back to the last path
    segment of a ``Location`` header. Pure — no network.
    """
    if isinstance(data, dict):
        for env in _ID_ENVELOPES:
            if isinstance(data.get(env), dict):
                data = data[env]
                break
        if isinstance(data, dict):
            for key, value in data.items():
                if key.lower() in ID_KEYS and isinstance(value, (str, int)):
                    return str(value)
    loc = None
    if headers:
        loc = headers.get("location") or headers.get("Location")
    if loc:
        return loc.rstrip("/").split("/")[-1]
    return None


def make_canary(prefix: str = CANARY_PREFIX) -> str:
    """Generate a fresh, globally-unique canary marker."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def markers_in(victim_markers: list[str], body: str, *, min_len: int = MIN_MARKER_LEN) -> list[str]:
    """Return which of ``victim_markers`` appear in ``body`` (case-insensitive).

    Short markers are skipped to avoid incidental-substring false positives — a real
    canary (planted nonce, email, long id) is well above the threshold.
    """
    if not body or not victim_markers:
        return []
    low = body.lower()
    return [m for m in victim_markers if m and len(m) >= min_len and m.lower() in low]


#: HIGH-PRECISION PII shapes for the differential-PII fallback oracle. Deliberately
#: conservative (the FP risk of loose PII regex is real): an email address and a 12-digit
#: national id (KZ IIN) are self-identifying and rarely collide with incidental text. Loose
#: shapes (bare names, short numbers, generic phone runs) are intentionally EXCLUDED.
_PII_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.I)
_PII_IIN_RE = re.compile(r"\b\d{12}\b")


def extract_pii_tokens(body: str, *, cap: int = 50) -> set[str]:
    """Pull self-identifying PII tokens (emails, 12-digit national ids) out of a body.

    Pure, conservative — used by the escalation engine's differential-PII fallback oracle
    to recover cross-user reads where no PLANTED canary is echoed but real other-user PII is
    (a profile/booking endpoint returning real emails). The caller subtracts the attacker's
    OWN baseline PII and requires per-id distinctness, so a leak is a foreign, self-identifying
    value the attacker should not see — never a bare 2xx.
    """
    if not body:
        return set()
    out: set[str] = set()
    for rx in (_PII_EMAIL_RE, _PII_IIN_RE):
        for m in rx.findall(body):
            out.add(m.strip().lower())
            if len(out) >= cap:
                return out
    return out


def mask_marker(marker: str) -> str:
    """PII-safe masking of a marker for storage in a finding (proves the match only)."""
    marker = (marker or "").strip()
    if len(marker) <= 8:
        return "***"
    return f"{marker[:6]}…{marker[-3:]}"


def flag_in_evidence(flag: str, *evidence_blobs: str, min_len: int = MIN_MARKER_LEN) -> bool:
    """Flag-oracle: did a *planted* secret actually get exfiltrated into a finding's evidence?

    Generalizes the canary oracle from the cross-user case to ground-truth measurement: a
    control app (VAmPI, crAPI, Juice Shop) is seeded with a unique planted secret in a
    victim record, and a finding COUNTS as truly-proven only when that exact flag appears in
    the evidence the scanner captured — exfiltrated, not merely "the endpoint returned 200".
    This is what lets the harness score real recall instead of counting acknowledgements.

    ``evidence_blobs`` are any response/evidence strings to search (body, description,
    content_markers…). Same case-insensitive, min-length substring rule as ``markers_in``.

    A finding may store the flag either raw OR **masked** (``mask_marker`` — the PII-safe
    form leo writes into cross-user evidence). The mask is deterministically derived from
    the exact flag, so a masked hit is still proof the scanner captured *that* flag (a
    200-without-data can never produce it) — both forms count.
    """
    if not flag:
        return False
    haystack = "\n".join(b for b in evidence_blobs if b)
    if markers_in([flag], haystack, min_len=min_len):
        return True
    masked = mask_marker(flag)
    return masked != "***" and masked in haystack
