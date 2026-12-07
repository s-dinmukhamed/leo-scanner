"""Cross-stage discovered-ID pool — the OMEGA capability-chaining primitive at data level.

Motivation
----------
The single biggest structural gap between 3-CRIT/12h and 11-CRIT/4h on the a reference target postmortem
was NOT a missing detector — it was that any UUID / int-id / hex-id a stage extracted from
a response body was thrown away instead of becoming ATTACKER INPUT for the next probe.

- The audit-log IDOR (P0-08) dumped 184K user UUIDs; the query-id sweep then tested only
  ``±1 integer neighbours`` around a base id, so those UUIDs were never used as
  ``?userId=`` — the actual CRIT (a foreign admin's log) sat unfound.
- The admin-analytics BFLA (P0-02) leaked course/enrollment UUIDs; those UUIDs never fed a
  cross-tenant probe or a body-spoof.
- The audit-log-forgery (P0-12) needed an admin UUID as the ``user_id`` in the POST body;
  the UUID was already dumped by an earlier stage, but no primitive carried it forward.

What this module gives
----------------------
- :func:`harvest_ids` — regex-extract id-shaped tokens from any response body (works on JSON
  strings, XML, HTML — the pattern is content-shape, not path-shape, so it is universal).
- :func:`pool_add` / :func:`pool_get` — thread-through-``job`` state that any stage can
  populate as it sees responses, and any downstream stage can consume as attacker input.
- :func:`pool_snapshot` — read-only view for logging / dashboards.

It is NOT a checklist — it is a mechanism. Nothing here matches endpoint paths, product
names, or vertical-specific keys; every id that flows through is one the target itself
handed out in a response body, so the pool auto-adapts to whatever id shapes each target
uses (Supabase workspace UUIDs, Rails numeric ids, Firebase document ids, Stripe ``cus_``
prefixes — all captured by the same three regex families).

Bounded on purpose: each pool is capped so a runaway id-space (Elasticsearch dump, GraphQL
introspection) cannot exhaust memory; oldest ids are evicted in insertion order.
"""

from __future__ import annotations
import logging

import re
from typing import Iterable, Optional, TYPE_CHECKING

if TYPE_CHECKING:  # avoid runtime import cycle with models.py
    from ..models import ScanJob

# ----------------------------------------------------------------------------
# ID-shape regexes — content-shape only, no path/vertical assumptions
# ----------------------------------------------------------------------------

# Canonical UUIDv4 shape (also matches other v1-v5 UUIDs). The hyphenation is
# meaningful: an unhyphenated 32-hex run is caught by the hex-hash regex below,
# where it can be dedup'd separately.
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.I,
)

# High-cardinality integer id: 5+ digits (below that, false positives from year/count/etc
# swamp real ids). Not word-bounded on digits alone — we require a non-word boundary or a
# specific JSON/URL context character so an int embedded in a bigger token isn't split.
_INT_ID_RE = re.compile(r"(?<![0-9a-zA-Z_])(?P<n>[1-9][0-9]{4,15})(?![0-9a-zA-Z_])")

# Long hex hash — 24..64 hex chars in one run, common shape for Firebase doc ids,
# MongoDB ObjectIds (24 hex), git-like sha, session ids, opaque tokens.
_HEX_ID_RE = re.compile(r"(?<![0-9a-zA-Z])(?P<h>[0-9a-f]{24,64})(?![0-9a-zA-Z])", re.I)

# Prefixed-opaque id: patterns like ``cus_ABC123``, ``org_x9y2``, ``ws_zzz`` — Stripe /
# Supabase / Slack / GitHub style. Prefix is 2-6 alphabetic chars + ``_`` + 8+ base62.
_PREFIXED_ID_RE = re.compile(
    r"\b(?P<p>[a-z]{2,6})_(?P<r>[A-Za-z0-9]{8,64})\b",
)

# Bounded pool capacity per kind — a runaway response (Elastic dump, Firebase collection)
# must not exhaust memory. FIFO-evict past this size.
_POOL_MAX_PER_KIND = 5000

# Value-shape blocklist for the int-id extractor — throw away obvious non-ids so
# ``?userId=<foreign_uuid_pool>`` doesn't get polluted with millis-since-epoch and phone
# numbers. Kept small on purpose (over-filter = under-collect, and the harvest is bounded).
_INT_ID_BLACKLIST_PATTERNS = (
    re.compile(r"^1[5-9][0-9]{11,12}$"),      # ms-since-epoch (2017-2030)
    re.compile(r"^[0-9]{15,16}$"),            # card PANs / very-long ints
    re.compile(r"^7[0-9]{10}$"),              # RU mobile phone shape (78123456789)
    re.compile(r"^[+]?1?[0-9]{10}$"),         # NANP phone shape
)


def _is_blacklisted_int(s: str) -> bool:
    return any(p.match(s) for p in _INT_ID_BLACKLIST_PATTERNS)


# ----------------------------------------------------------------------------
# Harvest primitive
# ----------------------------------------------------------------------------

def harvest_ids(body: str, *, own_ids: Optional[Iterable[str]] = None) -> dict[str, set[str]]:
    """Extract id-shaped tokens from a response body.

    Returns ``{"uuid": {...}, "int": {...}, "hex": {...}, "prefixed": {...}}`` — each set
    contains DISTINCT id tokens found in the body, minus anything in ``own_ids`` (the
    caller's own principal ids, so a self-echo doesn't get harvested as a foreign id).

    Content-shape only — no path/vertical/product assumption. Every regex is universal to
    HTTP APIs (UUIDs, high-cardinality ints, long hex, prefix_opaque). A target that
    hands out any of those in a response body populates the pool automatically.
    """
    if not body or len(body) < 8:
        return {"uuid": set(), "int": set(), "hex": set(), "prefixed": set()}
    own = {str(o).strip().lower() for o in (own_ids or []) if o}
    # Cap the scanned window per body so a 20MB Elastic dump doesn't stall regex — the
    # first ~256KB carries enough ids to feed the next probe class either way.
    text = body[:262144]

    uuids = {m.group(0).lower() for m in _UUID_RE.finditer(text)}
    ints = {m.group("n") for m in _INT_ID_RE.finditer(text)
            if not _is_blacklisted_int(m.group("n"))}
    hexes = {m.group("h").lower() for m in _HEX_ID_RE.finditer(text)
             # Reject full-uuid re-matches (uuid regex already got them) — a hex-only
             # extractor shouldn't double-count the same token in a different bucket.
             if "-" not in m.group("h")}
    prefixed = {f"{m.group('p')}_{m.group('r')}" for m in _PREFIXED_ID_RE.finditer(text)}

    # Subtract own_ids across every bucket so the attacker's own account doesn't feed
    # back into cross-user probes as a foreign target.
    return {
        "uuid": {t for t in uuids if t.lower() not in own},
        "int": {t for t in ints if t not in own},
        "hex": {t for t in hexes if t.lower() not in own},
        "prefixed": {t for t in prefixed if t.lower() not in own},
    }


# ----------------------------------------------------------------------------
# Job-scoped pool helpers
# ----------------------------------------------------------------------------

def _pool(job: "ScanJob") -> dict[str, set[str]]:
    """Lazy-init the per-job pool container."""
    p = job._discovered_ids  # noqa: SLF001 — deliberate access to the private-attr container
    if p is None:
        p = {"uuid": set(), "int": set(), "hex": set(), "prefixed": set()}
        job._discovered_ids = p
    return p


def pool_add(job: "ScanJob", body: str, *, own_ids: Optional[Iterable[str]] = None) -> int:
    """Harvest ids out of ``body`` and add them to the job-scoped pool.

    Returns the count of NEW ids added across all buckets (i.e. those not already in the
    pool from a prior response). Silent on error — a harvest failure must never abort the
    calling stage; the pool is opportunistic capability, not a correctness invariant.

    Bounded: each bucket is capped at :data:`_POOL_MAX_PER_KIND` with FIFO eviction, so
    a Firebase dump / GraphQL introspection can't blow memory.
    """
    if not body:
        return 0
    try:
        harvested = harvest_ids(body, own_ids=own_ids)
    except Exception:  # noqa: BLE001 — harvest is opportunistic
        return 0
    p = _pool(job)
    added = 0
    for kind, tokens in harvested.items():
        bucket = p.setdefault(kind, set())
        for t in tokens:
            if t in bucket:
                continue
            if len(bucket) >= _POOL_MAX_PER_KIND:
                # Sets don't preserve order — approximate FIFO by dropping any element.
                # The pool's value is bulk cross-user coverage, so this is fine.
                bucket.pop()
            bucket.add(t)
            added += 1
    return added


def pool_get(job: "ScanJob", kind: str = "uuid", *, limit: Optional[int] = None) -> list[str]:
    """Return foreign ids of ``kind`` harvested so far. ``kind`` in
    ``{"uuid", "int", "hex", "prefixed"}`` or ``"all"`` for a merged list.

    A ``limit`` caps the returned slice for callers that fire per-id probes (a foreign-UUID
    ?userId= sweep pays for itself in ~50 ids; walking the entire pool is wasteful).
    """
    p = _pool(job)
    if kind == "all":
        merged: list[str] = []
        for k in ("uuid", "prefixed", "hex", "int"):   # richest-shape first
            merged.extend(sorted(p.get(k, set())))
        return merged if limit is None else merged[:limit]
    tokens = sorted(p.get(kind, set()))
    return tokens if limit is None else tokens[:limit]


def pool_snapshot(job: "ScanJob") -> dict[str, int]:
    """Compact size-by-kind view for logging / dashboards."""
    p = _pool(job)
    return {k: len(p.get(k, set())) for k in ("uuid", "int", "hex", "prefixed")}


# ----------------------------------------------------------------------------
# UUIDv1 timestamp-neighbour predictor
# ----------------------------------------------------------------------------

# RFC 4122 v1: 60-bit timestamp = 100-nanosecond intervals since 1582-10-15.
# The timestamp is spread across three fields:
#   time_low         (lowest 32 bits)  — first hyphen-group
#   time_mid         (middle 16 bits)  — second hyphen-group
#   time_hi_version  (top 12 bits + 4-bit version) — third group, MSB nibble is version
#
# The wire order after unhyphenation is: time_hi_ver + time_mid + time_low + clock_seq + node.
# Recovering the 60-bit timestamp lets us walk ±N steps and reformat as valid v1 UUIDs
# with the same clock_seq + node. Two consecutive v1 UUIDs minted within microseconds of
# each other on the same host are trivially predictable — the operational lesson from every
# generator that uses ``uuid.uuid1()`` without a hardened clock is: adjacent objects have
# adjacent UUIDs, always.


def is_uuid_v1(uuid_str: str) -> bool:
    """True if the string is a valid RFC 4122 v1 UUID (third group starts with '1')."""
    if not uuid_str or len(uuid_str) != 36:
        return False
    parts = uuid_str.split("-")
    if len(parts) != 5:
        return False
    if len(parts[0]) != 8 or len(parts[1]) != 4 or len(parts[2]) != 4:
        return False
    if len(parts[3]) != 4 or len(parts[4]) != 12:
        return False
    # Third group's leading nibble encodes the version. v1 = '1'.
    return parts[2][0] == "1"


def uuid_v1_neighbours(uuid_str: str, *, count: int = 20, step: int = 1) -> list[str]:
    """Generate ``count`` UUIDv1 strings adjacent to ``uuid_str`` by ± timestamp step.

    The ``step`` is in 100-nanosecond intervals (RFC 4122 v1 unit). ``step=1`` produces
    the immediately-adjacent UUID; a target that mints two objects within one 100-ns
    window is rare, so callers usually walk with larger steps (10 / 100 / 1000) or
    combine several small ones.

    Returns an empty list on any parse error — a safe no-op for non-v1 inputs.
    """
    if not is_uuid_v1(uuid_str):
        return []
    try:
        parts = uuid_str.split("-")
        time_low = int(parts[0], 16)
        time_mid = int(parts[1], 16)
        time_hi_and_version = int(parts[2], 16)
        version = (time_hi_and_version >> 12) & 0xF
        if version != 1:
            return []
        time_hi = time_hi_and_version & 0x0FFF
        # Reassemble the 60-bit timestamp: high 12 bits + mid 16 + low 32.
        base_ts = (time_hi << 48) | (time_mid << 32) | time_low
    except (ValueError, IndexError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []

    out: list[str] = []
    # Emit ± count//2 neighbours around the base, skipping the base itself.
    half = max(1, count // 2)
    for i in range(-half, half + 1):
        if i == 0:
            continue
        offset = i * step
        new_ts = base_ts + offset
        if new_ts < 0 or new_ts >= (1 << 60):
            continue
        new_time_low = new_ts & 0xFFFFFFFF
        new_time_mid = (new_ts >> 32) & 0xFFFF
        new_time_hi = (new_ts >> 48) & 0x0FFF
        new_time_hi_ver = (1 << 12) | new_time_hi   # re-stamp version=1
        candidate = (
            f"{new_time_low:08x}-{new_time_mid:04x}-{new_time_hi_ver:04x}-"
            f"{parts[3]}-{parts[4]}"
        )
        out.append(candidate)
        if len(out) >= count:
            break
    return out
