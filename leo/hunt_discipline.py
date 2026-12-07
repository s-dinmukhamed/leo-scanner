"""The hunt discriminator — one shared rule for the tool AND the attacker-brain.

The catalog is the floor, not the ceiling. A hunt hypothesis must be DERIVED from a model
of this target's value flow; a bet a fingerprint alone could have produced is coverage-floor
work, not a hunt. This module is the single enforced home of that boundary so both the
interactive `hunt_hypothesis` tool and the headless attacker-brain generator reject canned
bets the same way — the rule can never drift between the two paths, nor be quietly softened
back into an artifact→check lookup.

The rule: reject to the floor iff the bet names a blindly-detectable artifact (Sentry,
actuator, an open datastore, a missing header, …) AND its rationale articulates NO ownership
/ value / money / role reasoning. The artifact being present is fine — an exposed Redis that
leaks a tenant's session tokens IS a hunt. The *absence of a model* is the disqualifier.
"""

from __future__ import annotations

import re

# Artifacts a blind scanner already fingerprints. A bet naming ONLY these, with no
# ownership/value/money rationale, is coverage-floor — not a hunt hypothesis.
FLOOR_ARTIFACT_RE = re.compile(
    r"\b(sentry|actuator|\.env|phpinfo|swagger|openapi|heapdump|/metrics|prometheus|"
    r"grafana|telescope|xmlrpc|\.git|wp-json|default[\s-]*cred|cors\b|wildcard|"
    r"missing\s+(header|hsts|csp)|hsts|clickjack|x-frame|tls\b|cipher|"
    r"redis|memcached|elasticsearch|mongodb|kafka|zookeeper|"
    # a BARE 'no rate limit' / 'missing captcha' is Informative per program scope (no proven
    # loss) — floor. A rate-limit bet that chains to a real outcome carries other MODEL tokens
    # (ATO, another account, credential stuffing), so it still clears the gate as a hunt.
    r"rate[\s-]*limit|captcha|"
    r"bucket|directory\s+listing|debug\s+endpoint|introspection|version\s+disclos)\b",
    re.I,
)
# The vocabulary of a real target model: ownership, tenancy, money, role gradient, workflow.
# Deliberately disjoint from FLOOR_ARTIFACT_RE — a token that names a blindly-detectable
# artifact (cors/tls/rate-limit) is NOT model vocabulary; only reasoning about who owns what,
# what is gated, and which trust boundary breaks belongs here.
MODEL_TOKEN_RE = re.compile(
    r"\b(own(s|er|ed)?|belongs?|tenant|cross[\s-]*tenant|compan|org\b|"
    r"another\s+(user|owner|account|compan|tenant|org)|other\s+(user|owner|account)|"
    r"cross[\s-]*account|order|invoice|seat|plan\b|tier|paywall|premium|subscription|"
    r"trial|balance|refund|payout|coupon|quota|price|"
    # non-BOLA crit axes so the gate is not blind to race/workflow/input-trust hunts:
    r"race|replay|idempoten|redirect_uri|redirect|webhook|hmac|signature|double[\s-]*(spend|credit)|"
    r"workflow|state\s+machine|role|privileg|escalat|mass[\s-]*assign|impersonat|"
    r"account\s+takeover|\bato\b|credential\s+stuff|"
    r"invite|onboard|enrol|gated|unauthor|without\s+pay|for\s+free|id\s+belong|"
    # BaaS platform-escalation vocabulary so a Supabase/Firebase/Hasura/Strapi platform-chain
    # bet clears the gate — the CHAIN (SECURITY DEFINER RPC → refresh_tokens dump → ATO,
    # open Firebase rules → cross-tenant read, Hasura admin-secret → full DB, Strapi role
    # mass-assign) is real value-flow reasoning, not a floor artifact. Without this, a
    # legit "supabase RPC returns rows anon, dump auth.refresh_tokens = universal ATO" bet
    # would be routed to floor because "supabase" / "firebase" / "hasura" alone read as
    # a fingerprint. Keep the tokens tight to the platform-specific escalation vocabulary.
    r"security[\s-]*definer|refresh[\s-]*token|anon[\s-]*key|rpc\b|"
    r"supabase|firebase|firestore|hasura|postgrest|strapi|directus|pocketbase|"
    r"admin[\s-]*secret|open[\s-]*rules|register[-\s]*admin)\b",
    re.I,
)

# A model basis shorter than this is a label, not a rationale — the fingerprint-lookup the
# discriminator exists to refuse.
MIN_MODEL_BASIS = 40


# Priority scoring — rank a bet the way the hunt loop already says to (CLAUDE.md: "rank by
# impact × likelihood-the-dev-was-lazy-here"), made explicit instead of mental. Impact comes
# from the bet's claimed severity; likelihood is the operator's estimate that the dev cut the
# corner HERE (0-1). The product is the order to fire bets in — highest first — and, once a bet
# lands, the order to remediate confirmed findings in. Deliberately NOT a gate: a low score never
# blocks a fire (the operator already committed), it only ranks.
_SEVERITY_IMPACT = {
    "critical": 1.0, "crit": 1.0,
    "high": 0.7,
    "medium": 0.4, "med": 0.4,
    "low": 0.2,
    "info": 0.05, "informational": 0.05,
}


def priority_score(severity: str, likelihood: float) -> float:
    """impact(severity) × likelihood(dev-cut-the-corner-here), clamped to [0,1], 3 d.p.

    ``severity`` is the bet's claimed severity if it lands; ``likelihood`` the operator's 0-1
    estimate that the check is actually missing here. Unknown severity falls to the HIGH weight
    (same default the tool applies when it files), so an unlabelled bet is never scored as noise.
    """
    impact = _SEVERITY_IMPACT.get((severity or "").strip().lower(), 0.7)
    like = min(1.0, max(0.0, float(likelihood)))
    return round(impact * like, 3)


# --------------------------------------------------------------------------------------
# The LLM judge — authority OVER the regex, when a client is supplied. See judge_floor_bet.
# --------------------------------------------------------------------------------------
_JUDGE_SYSTEM = (
    "You are the hunt/floor discriminator for an authorized pentest tool. You REFUTE: the "
    "default verdict is 'floor'. A bet earns 'hunt' ONLY if the BASIS draws a causal chain — "
    "<artifact or endpoint> -> <trust boundary crossed> -> <what the attacker OWNS or STEALS>. "
    "Missing any link is 'floor'. An artifact (open Redis, Sentry, missing header, exposed "
    "bucket, no rate limit) is fine AS LONG AS the basis explains what it lets the attacker "
    "own or steal across a boundary — 'exposed Redis is the session store, replay another "
    "user's token = ATO' is a hunt; 'redis reachable, tenant data inside somewhere' is a "
    "re-labeled artifact = floor. Judge the BASIS reasoning, never the vocabulary.\n"
    'Reply ONLY with JSON: {"verdict":"hunt"|"floor","missing_link":"<absent link, or empty>"}'
)


def judge_floor_bet(claim: str, basis: str, llm=None) -> tuple[bool, str]:
    """LLM authority over the regex pre-filter. Returns ``(is_floor, reason)`` — a drop-in
    for :func:`is_floor_bet` with identical semantics.

    ``llm`` is any object exposing ``complete_json(system=..., prompt=..., max_tokens=...)``
    (the correlation_ai ``LLMClient`` seam), or ``None``. On ``None`` / any LLM failure /
    malformed reply, this returns the deterministic regex verdict unchanged — the judge is
    additive enrichment, NEVER load-bearing (same contract as correlation_ai). It exists to
    separate a real value-flow chain from a floor artifact wearing one model word — the class
    the regex provably cannot (a laundered 'redis + tenant' bet scores identically to a real
    session-store-replay-ATO bet). UNVALIDATED for reasoning quality until measured against
    tests/harness/hunt_gt.py with a live key; keep opt-in until those numbers exist.
    """
    regex_floor, regex_why = is_floor_bet(claim, basis)
    if llm is None:
        return regex_floor, regex_why
    try:
        out = llm.complete_json(
            system=_JUDGE_SYSTEM,
            prompt=f"claim: {claim}\nbasis: {basis}",
            max_tokens=200,
        )
    except Exception:  # network / auth / rate-limit / SDK — degrade to the deterministic gate
        return regex_floor, regex_why
    if not isinstance(out, dict) or out.get("verdict") not in ("hunt", "floor"):
        return regex_floor, regex_why  # malformed reply → deterministic fallback
    if out["verdict"] == "hunt":
        return False, ""
    missing = str(out.get("missing_link", "")).strip()
    why = (
        f"judge: floor — {missing or 'no artifact->boundary->theft chain in the basis'}. "
        "Route it to the blind sweep and spend the hunt slot on a value-flow-derived bet."
    )
    return True, why


def is_floor_bet(claim: str, basis: str) -> tuple[bool, str]:
    """True (+ reason) if this bet is a coverage-floor artifact dressed as a hunt hypothesis.

    ``claim`` is the one-line bet; ``basis`` is the stated model rationale. The artifact match
    is looked for across both; the model-token match is required in the *basis* specifically —
    naming a company in the claim does not launder an unreasoned artifact bet.
    """
    blob = f"{claim}\n{basis}"
    if FLOOR_ARTIFACT_RE.search(blob) and not MODEL_TOKEN_RE.search(basis):
        return True, (
            "artifact-keyed bet with no ownership/value/money rationale — this is a "
            "coverage-floor detector, not a hunt hypothesis. Route it to the blind sweep "
            "(sweep_debug_endpoints / run_service_exposure / nuclei / run_cors_scan) and spend "
            "the hunt slot on a bet derived from THIS target's value flow."
        )
    return False, ""
