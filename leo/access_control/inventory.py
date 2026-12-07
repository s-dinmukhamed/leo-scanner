"""Object-ownership inventory — L1: which concrete object references each identity owns.

The #1 empirical reason object-level authz went DARK in calibration (VAmPI, Juice Shop)
was NOT a missing session — two identities and a decisive canary were imported — but that
the IDOR candidate generator only ever produced numeric neighbours (id±1) and values it had
already seen, so it never actually REQUESTED the *victim's* real object. The canary
confirmation therefore never had a cross-tenant response to fire on.

This module harvests, per principal, the concrete object-reference values that principal
demonstrably owns / can see, so the agent can substitute ONE identity's real ids into
ANOTHER identity's request — the exact probe a cross-tenant read requires.

Two precise sources (no crawler change, no imprecise multi-owner attribution):
  1. Per-principal identity markers from ``RoleManager.canaries()`` — email / username /
     user_id / IIN etc. These are exactly one owner each and are the object key for the
     whole class of ``/users/{username}``, ``/users/{id}`` endpoints (the VAmPI crit).
  2. Id-like values from the example URLs of endpoints reachable by EXACTLY ONE authed
     principal — an id in a URL only that principal reached is attributable to them
     (a basket / order / doc id). Endpoints reachable by several principals are skipped
     (ambiguous ownership → would poison the cross-identity pool).
"""

from __future__ import annotations
import logging

import base64
import json
from dataclasses import dataclass, field

from . import heuristics as H

_MAX_REF_LEN = 128           # ignore absurdly long "ids" (likely not object refs)
_MAX_REFS_PER_PRINCIPAL = 40  # keep the substitution pool bounded

#: JWT/session claim keys whose VALUE is a concrete object reference — the exact
#: cross-tenant substitution pool a horizontal probe needs. ``sub``/``user_id`` is the
#: principal's own id; ``tenant_id``/``org_id``/``company_id`` is the tenant boundary.
_ID_CLAIM_KEYS = frozenset({
    "sub", "user_id", "uid", "userid", "id", "account_id", "accountid",
    "tenant_id", "tenantid", "tid", "org_id", "orgid", "organization_id",
    "company_id", "companyid", "workspace_id", "workspaceid", "group_id",
    "customer_id", "customerid", "oid",
})


def _decode_jwt_claims(token: str) -> dict:
    """Decode a JWT payload WITHOUT verifying the signature — we read id claims to seed
    the substitution pool, we never trust the token. ``{}`` if it is not a JWT."""
    try:
        seg = token.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        data = json.loads(base64.urlsafe_b64decode(seg.encode()))
        return data if isinstance(data, dict) else {}
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return {}


def _claim_id_values(claims: dict) -> list[str]:
    """Concrete id-like claim values from a decoded JWT payload (bounded, stringified)."""
    out: list[str] = []
    for k, v in claims.items():
        if k.lower() not in _ID_CLAIM_KEYS:
            continue
        if isinstance(v, (str, int)):
            s = str(v).strip()
            if s and len(s) <= _MAX_REF_LEN:
                out.append(s)
    return out


def _is_id_key(key: str) -> bool:
    """True for a JSON field name whose value is an object reference (``id``, ``*_id``,
    ``orderId``, ``uuid``, ``slug``) — the ids a list/collection response EMITS."""
    k = key.lower()
    if k in _ID_CLAIM_KEYS or k in ("uuid", "guid", "slug", "ref", "code"):
        return True
    return k.endswith("_id") or (k.endswith("id") and len(k) > 2 and not k.endswith("void"))


def _response_id_values(obj, _depth: int = 0) -> list[str]:
    """Id-like scalar values from a parsed JSON response body — keys named ``id`` /
    ``*_id`` / ``*Id`` / ``uuid`` / ``slug`` whose value is a short scalar. Bounded
    recursion + list width. These are the object references a collection/list endpoint
    emits; attributing them to the requester is what URL-only harvesting never sees on a
    contract-less SPA (the starved-BOLA-seed-pool gap)."""
    out: list[str] = []
    if _depth > 6:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (str, int)) and not isinstance(v, bool) and _is_id_key(k):
                s = str(v).strip()
                if s and len(s) <= _MAX_REF_LEN:
                    out.append(s)
            elif isinstance(v, (dict, list)):
                out.extend(_response_id_values(v, _depth + 1))
    elif isinstance(obj, list):
        for it in obj[:50]:  # bound list width — a page of results, not the whole dump
            out.extend(_response_id_values(it, _depth + 1))
    return out


@dataclass
class ObjectInventory:
    """Per-principal set of concrete object-reference values seen as owned/visible."""

    by_principal: dict[str, set[str]] = field(default_factory=dict)

    def add(self, principal: str, value: str) -> None:
        v = (value or "").strip()
        if not v or len(v) > _MAX_REF_LEN:
            return
        bucket = self.by_principal.setdefault(principal, set())
        if len(bucket) < _MAX_REFS_PER_PRINCIPAL:
            bucket.add(v)

    def owned(self, principal: str) -> set[str]:
        return self.by_principal.get(principal, set())

    def foreign_refs(self, principal: str) -> set[str]:
        """Refs owned by OTHER principals — the cross-identity substitution pool for
        ``principal``. A ref this principal also owns is not a crossing, so it is removed."""
        out: set[str] = set()
        for other, vals in self.by_principal.items():
            if other != principal:
                out |= vals
        return out - self.owned(principal)

    def all_refs(self) -> set[str]:
        """Union of every principal's owned refs — the principal-agnostic substitution
        pool (the agent probes each candidate as every identity, and the canary oracle
        decides which pairing is an actual crossing)."""
        out: set[str] = set()
        for vals in self.by_principal.values():
            out |= vals
        return out

    @property
    def total_refs(self) -> int:
        return sum(len(v) for v in self.by_principal.values())


def harvest_inventory(emap, authed_principals: list[str],
                      canaries: dict[str, list[str]] | None = None,
                      principal_tokens: dict[str, str] | None = None,
                      response_samples: dict[str, list] | None = None) -> ObjectInventory:
    """Build the inventory from the crawl surface + per-principal canary markers.

    ``emap`` is the :class:`EndpointMap`; ``authed_principals`` the non-anonymous roles;
    ``canaries`` the ``RoleManager.canaries()`` map (principal -> owned identity markers);
    ``principal_tokens`` an optional principal -> bearer/session token map whose JWT id
    claims (``sub``/``tenant_id``/``org_id``/...) seed the cross-tenant substitution pool;
    ``response_samples`` an optional principal -> list of parsed-JSON response bodies whose
    id-like fields are the object references that principal's collection endpoints emitted.
    """
    inv = ObjectInventory()
    aset = set(authed_principals)

    # Source 1 — precise: per-principal identity markers.
    for principal, markers in (canaries or {}).items():
        if principal in aset:
            for m in markers:
                inv.add(principal, m)

    # Source 1b — precise: id-like claims decoded from each principal's own JWT/session
    # token (tenant_id/org_id/company_id/sub). These are exactly one owner each, so via
    # foreign_refs() principal A's org_id/user_id becomes B's cross-tenant probe value —
    # the substitution the numeric-neighbour sweep never has for opaque tenant ids.
    for principal, token in (principal_tokens or {}).items():
        if principal in aset and token:
            for v in _claim_id_values(_decode_jwt_claims(token)):
                inv.add(principal, v)

    # Source 2 — precise attribution: ids from endpoints reachable by exactly one authed
    # principal. Multi-owner endpoints are ambiguous and skipped.
    for ep in emap.endpoints:
        owners = [p for p in ep.reachable_by if p in aset]
        if len(owners) != 1:
            continue
        owner = owners[0]
        for ex in ep.examples:
            for v in H.path_id_values(ex):
                inv.add(owner, v)
            for _param, values in H.query_id_values(ex).items():
                for v in values:
                    inv.add(owner, v)

    # Source 2b — response-emitted ids: a collection/list endpoint's response body lists
    # object references (order ids, doc ids, user ids) owned/visible to the requester.
    # Attributing them to that principal feeds foreign_refs() the REAL ids another identity
    # must be probed with — the "which id a response emits" seed the URL-only harvest and
    # numeric-neighbour sweep never have on a contract-less SPA.
    for principal, bodies in (response_samples or {}).items():
        if principal not in aset:
            continue
        for body in bodies:
            for v in _response_id_values(body):
                inv.add(principal, v)
    return inv
