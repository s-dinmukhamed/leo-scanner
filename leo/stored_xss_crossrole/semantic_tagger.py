"""Semantic field->view tagger (Phase 3.2).

``stored_xss_crossrole`` requires ``fields``/``views`` to be specified manually
because there is no reliable way to know, purely from crawled URLs, WHICH
field renders unescaped and WHERE. This module closes that gap partially: it
statically greps JS bundles for dangerous DOM sinks (``dangerouslySetInnerHTML``,
raw ``.innerHTML =``, Vue ``v-html``, ``document.write``) and extracts the
property name being inserted — e.g. ``project.authorName`` -> ``authorName``.

HONESTY NOTE: this is NAME-MATCHING, not true data-flow analysis. It cannot
prove a given write-endpoint field actually reaches a given sink — it proposes
CANDIDATES by field-name similarity (matching the same curated-keyword style
already used elsewhere in this codebase, e.g. ``_PRIVILEGED_ROLE_WORDS``,
``_STATE_CHANGE_VERBS``). A wrong candidate costs nothing: ``stored_xss_crossrole``
will simply find no OAST callback for it and report zero findings — the
decisive oracle downstream is what keeps this heuristic layer safe to guess
with.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import XssFieldTarget, XssViewTarget

#: Property-chain capture: the LAST identifier segment is treated as the field name
#: (e.g. ``project.authorName`` -> ``authorName``, a bare ``name`` -> ``name``).
_IDENT = r"[A-Za-z_$][\w$]*"
_PROP_CHAIN = rf"(?:{_IDENT}\.)*({_IDENT})"

_DANGEROUS_SINK_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    # JSX source uses `attr={{__html: x}}`; bundled/transpiled output (what's
    # actually served and what we scan) turns that into an object property
    # `dangerouslySetInnerHTML: {__html: x}` — accept both separators.
    ("react-dangerously-set", re.compile(
        rf"dangerouslySetInnerHTML\s*[:=]\s*\{{\{{?\s*__html\s*:\s*{_PROP_CHAIN}")),
    ("raw-innerHTML", re.compile(rf"\.innerHTML\s*=(?!=)\s*{_PROP_CHAIN}")),
    ("vue-v-html", re.compile(rf'''v-html\s*=\s*["']{_PROP_CHAIN}["']''')),
    ("document-write", re.compile(rf"document\.write(?:ln)?\s*\(\s*{_PROP_CHAIN}")),
)

#: Path keywords suggesting a HIGHER-privilege view (candidate "viewer" pages) —
#: same convention as ``_PRIVILEGED_ROLE_WORDS``/``_STATE_CHANGE_VERBS`` elsewhere.
_PRIVILEGED_VIEW_HINTS: tuple[str, ...] = (
    "admin", "staff", "teacher", "moderator", "dashboard", "support",
    "queue", "manage", "review", "backoffice",
)

#: Generic property names too common/noisy to be useful signal on their own
#: (would match almost any object and flood suggestions with junk).
_IGNORED_FIELD_NAMES: frozenset[str] = frozenset({
    "innerHTML", "outerHTML", "html", "value", "text", "content", "data",
    "props", "state", "children", "style",
})


@dataclass(frozen=True)
class DangerousSink:
    """One dangerous-DOM-sink match found in a JS bundle."""

    kind: str
    field_hint: str


def detect_dangerous_sinks(js_bodies: list[str]) -> list[DangerousSink]:
    """Find dangerous DOM sinks and the field name flowing into them."""
    sinks: list[DangerousSink] = []
    seen: set[tuple[str, str]] = set()
    for body in js_bodies:
        for kind, pattern in _DANGEROUS_SINK_PATTERNS:
            for m in pattern.finditer(body):
                field = m.group(1)
                if not field or field in _IGNORED_FIELD_NAMES:
                    continue
                key = (kind, field)
                if key in seen:
                    continue
                seen.add(key)
                sinks.append(DangerousSink(kind=kind, field_hint=field))
    return sinks


def _write_endpoints(endpoint_map) -> list:
    return [
        e for e in endpoint_map.endpoints
        if e.method.upper() in ("POST", "PUT", "PATCH") and e.examples
    ]


def _privileged_get_endpoints(endpoint_map) -> list:
    out = []
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        path_lower = e.path_template.lower()
        if any(hint in path_lower for hint in _PRIVILEGED_VIEW_HINTS):
            out.append(e)
    return out


def suggest_targets(
    sinks: list[DangerousSink], endpoint_map,
    *, max_fields: int = 5, max_views: int = 5,
) -> tuple[list[XssFieldTarget], list[XssViewTarget]]:
    """Propose candidate ``fields``/``views`` for ``stored_xss_crossrole``.

    Field candidates: a write endpoint whose DISCOVERED params (query or form
    body) include a name matching a sink's field hint gets top priority; if no
    param-level match exists anywhere, every discovered write endpoint is
    offered as a lower-confidence candidate for the sink's field name (the
    body schema is usually unknown to the crawler — see ``Param.location``).

    View candidates: GET endpoints whose path suggests a higher-privilege
    audience (admin/staff/teacher/...) — the same keyword heuristic already
    used for ``_stage_privileged_register_probe``.
    """
    writes = _write_endpoints(endpoint_map)
    field_targets: list[XssFieldTarget] = []
    seen_fields: set[tuple[str, str]] = set()

    def _add_field(write_url: str, field: str) -> None:
        key = (write_url, field)
        if key in seen_fields or len(field_targets) >= max_fields:
            return
        seen_fields.add(key)
        field_targets.append(XssFieldTarget(write_url=write_url, field=field))

    for sink in sinks:
        matched_by_param = False
        for e in writes:
            if any(p.name == sink.field_hint for p in e.params):
                _add_field(e.examples[0], sink.field_hint)
                matched_by_param = True
        if not matched_by_param:
            # No param-level evidence anywhere — offer it against every write
            # endpoint as a lower-confidence guess (cheap to try, decisive
            # oracle downstream means a wrong guess just yields no finding).
            for e in writes:
                _add_field(e.examples[0], sink.field_hint)

    view_targets = [
        XssViewTarget(view_url=e.examples[0])
        for e in _privileged_get_endpoints(endpoint_map)[:max_views]
    ]

    return field_targets, view_targets
