"""Shared helper for passive URL-harvest adapters (gau, paramspider).

These tools return a flat list of URLs mined from web archives (Wayback,
CommonCrawl, OTX, URLScan) — the routes a live crawler physically can't reach:
removed endpoints, an old ``/v1`` still live behind a shipped ``/v2``, debug URLs,
and parameters long gone from the UI. To make those URLs reach the endpoint map
and the BOLA target list (instead of being dropped as informational findings),
each adapter emits a single :class:`~leo.models.Finding` whose
``raw['endpoints_detail']`` is the katana-shaped ``{method, template, example,
params}`` list — and registers its ``name`` in ``surface._STRUCTURED_SOURCES`` so
``_merge_structured`` folds it into the surface.

This module does the URL→endpoints_detail conversion once: scope-filter to the
target's registrable domain, collapse near-duplicate paths (numeric/hash segments
via :func:`normalize_path`, the same ``uro`` idea), and cap the count so an archive
with tens of thousands of URLs can't flood the map.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from ..discovery.normalizer import normalize_path
from ..origin_osint import _registrable

def target_host(target: str) -> str:
    """Extract the bare hostname from a URL, or return the target if already one."""
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]


#: Hard cap on unique endpoints emitted — an archive can return tens of thousands
#: of URLs; past a few hundred templates the marginal endpoint is noise that just
#: dilutes the BOLA target list. Collapsed/dropped counts are surfaced (never a
#: silent truncation).
DEFAULT_CAP = 500


def urls_to_endpoints_detail(
    urls, base_host: str | None, cap: int = DEFAULT_CAP
) -> tuple[list[dict], dict]:
    """Convert an iterable of raw URL strings into a deduped endpoints_detail list.

    Returns ``(detail, stats)`` where ``detail`` is a list of
    ``{method, template, example, params}`` dicts (method is always ``GET`` — an
    archived URL is a historical GET) and ``stats`` reports the funnel
    (``raw`` seen / ``in_scope`` / ``unique`` / ``emitted``) for the finding
    description so truncation is visible.
    """
    seen: dict[tuple[str, str, tuple[str, ...]], dict] = {}
    raw_count = 0
    in_scope = 0
    for url in urls:
        url = (url or "").strip()
        if not url:
            continue
        raw_count += 1
        parsed = urlparse(url)
        if not parsed.scheme.startswith("http"):
            continue
        host = parsed.hostname
        # Stay on the target's registrable domain (subdomains OK) — archives leak
        # off-host referenced URLs and we must not test third parties.
        if base_host and host and _registrable(host) != _registrable(base_host):
            continue
        in_scope += 1
        template = normalize_path(parsed.path)
        params = tuple(
            sorted(p for p in parse_qs(parsed.query, keep_blank_values=True).keys() if p)
        )
        key = ("GET", template, params)
        if key in seen:
            continue
        seen[key] = {
            "method": "GET",
            "template": template,
            "example": url,
            "params": list(params),
        }
    detail = list(seen.values())
    detail.sort(key=lambda d: (d["template"], d["params"]))
    stats = {
        "raw": raw_count,
        "in_scope": in_scope,
        "unique": len(detail),
        "emitted": min(len(detail), cap),
    }
    return detail[:cap], stats
