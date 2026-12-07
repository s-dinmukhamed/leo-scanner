"""The AI extension point for the access-control agent.

The agent calls an :class:`AccessControlAI` to (a) prioritize which endpoints to
test first and (b) generate IDOR candidate URLs (substituting other principals'
object references). :class:`DeterministicAI` is a fully working, LLM-free default;
swap in an LLM implementation of the same protocol to use endpoint *semantics*
(field names, business meaning) for smarter prioritization and candidate values.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Optional, Protocol, runtime_checkable

from ..discovery.models import Endpoint
from . import heuristics as H
from .inventory import ObjectInventory

logger = logging.getLogger("leo.accesscontrol.ai")

# An object-reference substitution must be a single clean id token, never a URL
# fragment. Reject whitespace / control chars / path-or-query structure so a value
# (especially an LLM-proposed one) can't inject traversal, an absolute URL, CRLF, extra
# path segments, or — via query separators & ; — an extra query parameter (substitute_
# query_param rebuilds the query by raw k=v concatenation, so 7&admin=1 would smuggle a param).
_UNSAFE_REF = re.compile(r"[\s/?#\\&;]|://|[\x00-\x1f]")


def _is_clean_ref(value: str) -> bool:
    return bool(value) and len(value) <= 128 and _UNSAFE_REF.search(value) is None


@dataclass(frozen=True)
class IDORCandidate:
    """A single object-reference substitution to probe (always a GET)."""

    url: str
    param: str            # the path segment index ("path[2]") or query param name
    value: str            # the substituted identifier
    source: str           # "example" | "neighbor" | "cross-identity" | "llm"


@runtime_checkable
class AccessControlAI(Protocol):
    """Pluggable intelligence for the access-control agent."""

    def prioritize_endpoints(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        """Return endpoints ordered by how worth-testing they are."""

    def idor_candidates(
        self, endpoint: Endpoint, inventory: Optional[ObjectInventory] = None
    ) -> list[IDORCandidate]:
        """Return object-reference substitutions to probe for ``endpoint``. When an
        ``inventory`` is given, the strongest candidates substitute OTHER identities'
        real owned refs (cross-tenant probe)."""


class DeterministicAI:
    """LLM-free implementation. Honest, explainable, good enough to ship.

    # AI hook: replace this with an LLM-backed class implementing the same
    # protocol. The LLM can read parameter/field names to (1) rank endpoints by
    # how likely they expose tenant data and (2) craft realistic id values. The
    # agent never changes — only this object is swapped.
    """

    def __init__(self, max_candidates: int = 6, neighbor_probe: bool = True) -> None:
        self._max_candidates = max_candidates
        self._neighbor_probe = neighbor_probe

    # -- prioritization ----------------------------------------------------

    def prioritize_endpoints(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        return sorted(endpoints, key=self._score, reverse=True)

    def _score(self, endpoint: Endpoint) -> int:
        """Heuristic worth-testing score: privileged paths and id params rank high."""
        score = 0
        if H.is_privileged_path(endpoint.path_template):
            score += 5
        if "{id}" in endpoint.path_template or "{uuid}" in endpoint.path_template:
            score += 4
        if "{hash}" in endpoint.path_template:
            score += 2
        if any(H.is_id_like(p.name) for p in endpoint.params):
            score += 3
        # More principals already reaching it => more interesting to differentiate.
        score += len(endpoint.reachable_by)
        return score

    # -- IDOR candidates ---------------------------------------------------

    def idor_candidates(
        self, endpoint: Endpoint, inventory: Optional[ObjectInventory] = None
    ) -> list[IDORCandidate]:
        seen: set[str] = set()
        cross: list[IDORCandidate] = []   # substitute OTHER identities' real owned refs
        local: list[IDORCandidate] = []   # example values + numeric neighbours (legacy)

        def _add(bucket: list, url: str, param: str, value: str, source: str) -> None:
            if value and url not in seen:
                seen.add(url)
                bucket.append(IDORCandidate(url=url, param=param, value=value, source=source))

        # Pool of identifier slots. Path slots come from the TEMPLATE placeholders
        # (authoritative — catches non-numeric ids like usernames/slugs) unioned with
        # per-example dynamism detection (covers templates lacking a placeholder).
        tmpl_idx = set(H.template_dynamic_indices(endpoint.path_template))
        path_pool: dict[int, set[str]] = {}
        query_pool: dict[str, set[str]] = {}
        for example in endpoint.examples:
            for idx in tmpl_idx | set(H.dynamic_path_indices(_path_of(example))):
                path_pool.setdefault(idx, set()).add(_segment(example, idx))
            for param, values in H.query_id_values(example).items():
                query_pool.setdefault(param, set()).update(values)

        # L1: the cross-identity substitution pool — every identity's real owned ref
        # (filtered to clean id tokens so a ref can't inject URL structure).
        cross_refs = sorted(r for r in inventory.all_refs() if _is_clean_ref(r)) if inventory else []

        for example in endpoint.examples:
            # (1) CROSS-IDENTITY — the probe a real cross-tenant read requires. Drop the
            # other identity's actual owned id into each id slot; the canary oracle then
            # confirms a genuine crossing. This is what numeric-neighbour sweeps miss.
            for idx in path_pool:
                current = _segment(example, idx)
                for ref in cross_refs:
                    if ref != current:
                        _add(cross, H.substitute_path_segment(example, idx, ref),
                             f"path[{idx}]", ref, "cross-identity")
            for param in query_pool:
                current = (H.query_id_values(example).get(param) or [""])[0]
                for ref in cross_refs:
                    if ref != current:
                        _add(cross, H.substitute_query_param(example, param, ref),
                             param, ref, "cross-identity")

            # (2) EXAMPLE + NEIGHBOUR — the legacy deterministic candidates.
            for idx, values in path_pool.items():
                pool = set(values)
                current = _segment(example, idx)
                if self._neighbor_probe:
                    pool.update(H.numeric_neighbors(current))
                for value in sorted(pool):
                    if value == current:
                        continue
                    _add(local, H.substitute_path_segment(example, idx, value),
                         f"path[{idx}]", value,
                         "neighbor" if value in H.numeric_neighbors(current) else "example")
            for param, values in query_pool.items():
                pool = set(values)
                current = (H.query_id_values(example).get(param) or [""])[0]
                if self._neighbor_probe and current:
                    pool.update(H.numeric_neighbors(current))
                for value in sorted(pool):
                    if value == current:
                        continue
                    _add(local, H.substitute_query_param(example, param, value),
                         param, value,
                         "neighbor" if value in H.numeric_neighbors(current) else "example")

        # Cross-identity first — it needs the fewest probes to prove a real crossing.
        return cross[: self._max_candidates] + local[: self._max_candidates]


def _path_of(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).path


def _segment(url: str, index: int) -> str:
    segments = _path_of(url).split("/")
    return segments[index] if 0 <= index < len(segments) else ""


# NOTE: a prior build shipped an optional L2 LLM-backed access-control AI
# (`LLMAccessControlAI`) that layered Claude-proposed endpoint ranking + IDOR
# candidates on top of DeterministicAI. It was removed to make leo fully
# autonomous (no external model calls). DeterministicAI above — including L1
# cross-identity object-reference substitution — is now the sole access-control AI.
