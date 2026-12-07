"""JS / HTML config recon — static extraction primitives.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). The only symbol the
rest of the codebase imports is :data:`_SCRIPT_SRC_RE`, used to pull external
``<script src=...>`` URLs out of an HTML body so the JS-bundle recon can fetch and
grep them for leaked config (API keys, Supabase/Firebase URLs, internal endpoints).
"""

from __future__ import annotations

import re

#: Matches ``<script ... src="URL">`` and captures the URL (group 1). Tolerates
#: single/double quotes, extra attributes, and arbitrary whitespace.
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


def script_srcs(html: str) -> list[str]:
    """Return every external script URL referenced in ``html`` (deduped, in order)."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _SCRIPT_SRC_RE.finditer(html or ""):
        url = m.group(1).strip()
        if url and url not in seen:
            seen.add(url)
            out.append(url)
    return out
