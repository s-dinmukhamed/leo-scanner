"""Passive BaaS-platform fingerprint matcher — the reasoning safety net.

This module encodes what a real intruder does the moment they recognise a hosted-backend
platform: don't record 'Supabase detected' as INFO and move on — fire the platform-specific
one-request-to-CRIT chain. The playbook and matcher live here so BOTH the ``set_target_model``
tool (Claude writes the platform explicitly) AND the deep-scan auto-hook (writes it when Claude
misses it) share ONE source of truth. Zero active probes — every fingerprint is a passive regex
over already-collected recon (HTML, JS bundles, response headers, discovered hostnames).

Playbook string ``chain`` becomes the ``platform_escalation`` value seeded on
``job._target_model``, and is echoed on every finding through the existing ``raw.target_model``
snapshot in :mod:`server.hunt_hypothesis`.

The safety net rule (auto-write to target model without ``set_target_model``) is deliberate: the
platform slot alone does not bypass the ``hunt_hypothesis`` model gate — the operator still owes
``objects_and_owners`` / ``money_gate`` / ``worst_outcome``. The auto-write only seeds the
platform axis so the hunt does not start blind.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

# ---------------------------------------------------------------------------
# Playbooks — one entry per supported platform slug.
#
# ``chain`` is the one-line escalation chain the operator commits to firing; it lands as
# ``platform_escalation`` on the target model and is echoed to every finding.
# ``crit_stop`` names the observation that closes the chain — the proof the finding is a
# CRIT with dumped-data evidence rather than a HIGH "platform is reachable" record.
# ---------------------------------------------------------------------------

PLATFORM_PLAYBOOKS: dict[str, dict[str, str]] = {
    "supabase": {
        "chain": (
            "anon-JWT → GET /rest/v1/ (tables) + /rest/v1/rpc (functions) → POST each RPC → "
            "SECURITY DEFINER returns rows = postgres superuser → auth.refresh_tokens dump → "
            "exchange refresh_token at /auth/v1/token?grant_type=refresh_token = universal ATO. "
            "Then vault.decrypted_secrets and integration tables (green_api / amo / bitrix)."
        ),
        "crit_stop": (
            "proven cross-tenant row read OR live JWT of another account OR one integration "
            "credential verified live against the vendor's API"
        ),
    },
    "firebase": {
        "chain": (
            "GET https://<project>.firebaseio.com/.json unauth → 200 = full RTDB dump; "
            "GET /v1/projects/<id>/databases/(default)/documents/<collection> unauth; "
            "GET /storage/v1/b/<bucket>/o unauth."
        ),
        "crit_stop": (
            "real user / order / PII documents returned to anonymous request from any of "
            "RTDB / Firestore / Storage"
        ),
    },
    "hasura": {
        "chain": (
            "POST /v1/graphql with x-hasura-admin-secret found in JS/env → "
            "{query:'{__schema{types{name}}}'} 200 = FULL DB read/write → generate dump "
            "queries per user / order / payment table."
        ),
        "crit_stop": "rows returned from any user / order / payment table",
    },
    "postgrest": {
        "chain": (
            "GET /rest/v1/ (OpenAPI enumerates tables) → GET /rest/v1/rpc (functions) → "
            "POST each RPC anon → SECURITY DEFINER returns rows = cross-tenant DB read."
        ),
        "crit_stop": "cross-tenant row read via anonymous PostgREST call",
    },
    "strapi": {
        "chain": (
            "GET /admin/auth/register-admin (open first-admin flow) OR POST /api/auth/local/"
            "register → verified JWT of role 'authenticated' → GET /api/users/me?populate=role "
            "→ role.id → PUT /api/users/<self-id> body {\"role\": <admin-role-id>} = mass-assign "
            "admin, then hit the admin API."
        ),
        "crit_stop": "admin-role JWT in hand + admin API returns data",
    },
    "directus": {
        "chain": (
            "POST /auth/register (if enabled) → JWT → PATCH /users/me {\"role\": <admin-uuid>} "
            "mass-assign OR enumerate /items/* with the anon role for tables missing rules."
        ),
        "crit_stop": "cross-tenant row read OR admin role assigned to self",
    },
    "pocketbase": {
        "chain": (
            "GET /api/collections → each collection's list/view rule; empty rule '' = public → "
            "GET /api/collections/<name>/records unauth returns real rows. Also POST /api/"
            "collections/users/records + role mass-assign where write rules are permissive."
        ),
        "crit_stop": "real PII / order / payment records returned unauth",
    },
    "custom": {
        "chain": "",
        "crit_stop": "",
    },
}

SUPPORTED_PLATFORMS: frozenset[str] = frozenset(PLATFORM_PLAYBOOKS)


def normalise_platform(value: str | None) -> str:
    """Return a canonical platform slug, or empty string if unknown/blank.

    Accepts a handful of common aliases (``firestore``/``rtdb`` -> ``firebase``,
    ``pgrst`` -> ``postgrest``) so callers do not have to remember the exact slug.
    """
    if not value:
        return ""
    v = value.strip().lower()
    aliases = {
        "firestore": "firebase",
        "rtdb": "firebase",
        "pgrst": "postgrest",
        "postgrestjs": "postgrest",
        "pb": "pocketbase",
    }
    v = aliases.get(v, v)
    return v if v in SUPPORTED_PLATFORMS else ""


# ---------------------------------------------------------------------------
# Fingerprints — passive matchers.
#
# Each :class:`Fingerprint` matches one signal for one platform. A single hit is enough for
# ``medium`` confidence; two independent hits from different fingerprint kinds raise it to
# ``high``. Fingerprints intentionally match on high-specificity tokens (SDK identifiers,
# reserved paths, canonical hostnames, canonical headers) so a random SaaS bundle mentioning
# "supabase" once in a comment does not tip.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Fingerprint:
    platform: str
    kind: str  # "sdk" | "hostname" | "header" | "path" | "cookie"
    pattern: re.Pattern[str]
    label: str


_FINGERPRINTS: tuple[Fingerprint, ...] = (
    # Supabase — SDK usage + canonical cookie + REST prefix under a supabase.co host.
    Fingerprint("supabase", "sdk", re.compile(r"@supabase/supabase-js"), "@supabase/supabase-js"),
    Fingerprint("supabase", "hostname", re.compile(r"\b[a-z0-9]{20}\.supabase\.co\b"), "*.supabase.co"),
    Fingerprint("supabase", "cookie", re.compile(r"\bsb-[a-z0-9]+-auth-token\b"), "sb-*-auth-token"),
    Fingerprint("supabase", "path", re.compile(r"\b/auth/v1/token\?grant_type=refresh_token\b"), "/auth/v1/token"),
    # PostgREST-standalone: the SDK-free case. /rest/v1/ + PGRST-* errors are the giveaway.
    # Only matches when NOT accompanied by a Supabase host (checked in detect_platform).
    Fingerprint("postgrest", "path", re.compile(r"\b/rest/v1/rpc/[A-Za-z_]"), "/rest/v1/rpc/*"),
    Fingerprint("postgrest", "header", re.compile(r"\bPGRST\d{3}\b"), "PGRSTxxx error hint"),
    # Firebase — API key + canonical hosts + SDK identifier.
    Fingerprint("firebase", "sdk", re.compile(r"firebase(?:app|/(?:app|auth|firestore|storage|database))"), "firebase-js sdk"),
    Fingerprint("firebase", "hostname", re.compile(r"\b[a-z0-9-]{3,}\.firebaseio\.com\b"), "*.firebaseio.com"),
    Fingerprint("firebase", "hostname", re.compile(r"\bfirestore\.googleapis\.com\b"), "firestore.googleapis.com"),
    Fingerprint("firebase", "hostname", re.compile(r"\b[a-z0-9-]{3,}\.firebaseapp\.com\b"), "*.firebaseapp.com"),
    # Hasura — admin-secret header/env, canonical GraphQL path.
    Fingerprint("hasura", "header", re.compile(r"\bx-hasura-(?:admin-secret|role|user-id)\b", re.I), "x-hasura-*"),
    Fingerprint("hasura", "header", re.compile(r"\bHASURA_(?:GRAPHQL_)?ADMIN_SECRET\b"), "HASURA_ADMIN_SECRET"),
    Fingerprint("hasura", "path", re.compile(r"\b/v1/graphql\b"), "/v1/graphql"),
    # Strapi — powered-by header, admin console, canonical auth endpoints.
    Fingerprint("strapi", "header", re.compile(r"\bX-Powered-By:\s*Strapi\b", re.I), "X-Powered-By: Strapi"),
    Fingerprint("strapi", "path", re.compile(r"\b/admin/auth/register-admin\b"), "/admin/auth/register-admin"),
    Fingerprint("strapi", "path", re.compile(r"\b/api/auth/local/register\b"), "/api/auth/local/register"),
    Fingerprint("strapi", "sdk", re.compile(r"@strapi/(?:strapi|admin)"), "@strapi/*"),
    # Directus — canonical admin console + collections/items namespace.
    Fingerprint("directus", "sdk", re.compile(r"@directus/(?:sdk|app)"), "@directus/*"),
    Fingerprint("directus", "path", re.compile(r"\b/collections/[A-Za-z_]+\b"), "/collections/*"),
    Fingerprint("directus", "path", re.compile(r"\b/items/[A-Za-z_]+\b"), "/items/*"),
    # PocketBase — canonical API prefix + admin console under /_/.
    Fingerprint("pocketbase", "path", re.compile(r"\b/api/collections/[A-Za-z_]+/records\b"), "/api/collections/*/records"),
    Fingerprint("pocketbase", "path", re.compile(r"\bpocketbase\b", re.I), "pocketbase token"),
    Fingerprint("pocketbase", "sdk", re.compile(r"\bPocketBase\("), "PocketBase("),
)


# Fingerprints that must be paired with another fingerprint to count. Prevents a passing
# mention of a canonical path (e.g. a docs URL to /v1/graphql) from tipping alone.
_REQUIRES_CORROBORATION: frozenset[tuple[str, str]] = frozenset({
    ("postgrest", "/rest/v1/rpc/*"),  # Supabase also uses /rest/v1/rpc — disambiguate below
    ("hasura", "/v1/graphql"),
})


def detect_platform(blobs: Iterable[str]) -> dict | None:
    """Scan text blobs for platform fingerprints; return the best match or ``None``.

    ``blobs`` is any iterable of text — JS bundles, HTML pages, response headers, discovered
    hostnames, environment / config snippets. The matcher is fully passive: no network is
    touched here. Multiple ``kind``s (SDK + hostname, header + path, …) for the same platform
    raise confidence to ``high``. If Supabase fingerprints are present, PostgREST-only tokens
    are suppressed (the Supabase stack already uses /rest/v1/ — attributing it to standalone
    PostgREST would be a false positive).
    """
    hits: dict[str, list[dict]] = {}
    for blob in blobs:
        if not blob or not isinstance(blob, str):
            continue
        for fp in _FINGERPRINTS:
            if fp.pattern.search(blob):
                hits.setdefault(fp.platform, []).append({
                    "kind": fp.kind, "label": fp.label,
                })

    if not hits:
        return None

    # Disambiguate: Supabase supersets PostgREST — a lone PostgREST hit under Supabase is noise.
    if "supabase" in hits and "postgrest" in hits:
        hits.pop("postgrest", None)

    # Drop platforms whose only signals are on the corroboration-required list.
    filtered: dict[str, list[dict]] = {}
    for platform, evidence in hits.items():
        distinct_kinds = {e["kind"] for e in evidence}
        requires_pair = any(
            (platform, e["label"]) in _REQUIRES_CORROBORATION for e in evidence
        )
        if requires_pair and len(distinct_kinds) < 2:
            continue
        filtered[platform] = evidence
    if not filtered:
        return None

    # Rank by (# distinct kinds, # hits) — the platform with the strongest multi-kind evidence wins.
    def _score(item: tuple[str, list[dict]]) -> tuple[int, int]:
        _, evidence = item
        return len({e["kind"] for e in evidence}), len(evidence)

    platform, evidence = max(filtered.items(), key=_score)
    distinct_kinds = {e["kind"] for e in evidence}
    confidence = "high" if len(distinct_kinds) >= 2 else "medium"

    return {
        "platform": platform,
        "confidence": confidence,
        "fingerprints": sorted({e["label"] for e in evidence}),
    }


def apply_to_job(job, blobs: Iterable[str]) -> dict | None:
    """Detect + seed ``job._target_model["platform"]`` if not already set.

    This is the safety net: when ``set_target_model`` has not been called yet, or was called
    without a ``platform``, the auto-hook writes the detected slug and the playbook chain onto
    the model so downstream tools (``hunt_hypothesis``, ``attacker_brain``, findings) see it.
    Never overwrites an explicit operator choice.

    Returns the detection dict (with ``platform`` / ``confidence`` / ``fingerprints``) so
    callers can surface it in tool responses — or ``None`` when nothing matched.
    """
    detected = detect_platform(blobs)
    if not detected:
        return None
    model = getattr(job, "_target_model", None) or {}
    if not model.get("platform"):
        model["platform"] = detected["platform"]
        model.setdefault("platform_escalation",
                         PLATFORM_PLAYBOOKS.get(detected["platform"], {}).get("chain", ""))
        job._target_model = model
    return detected
