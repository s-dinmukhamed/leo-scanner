"""Path normalization and lightweight HTML extraction for the crawler.

Pure functions with no model/network dependencies, so they are trivial to test.
HTML is parsed with regexes rather than a heavy dependency — good enough to pull
out links and forms for discovery.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

# -- path normalization ------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
_HEX_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUM_RE = re.compile(r"^\d+$")


def normalize_segment(segment: str) -> str:
    """Replace a dynamic path segment with a placeholder token."""
    if _NUM_RE.match(segment):
        return "{id}"
    if _UUID_RE.match(segment):
        return "{uuid}"
    if _HEX_RE.match(segment):
        return "{hash}"
    return segment


def normalize_path(path: str) -> str:
    """Normalize a URL path so dynamic instances collapse to one template.

    ``/users/123`` and ``/users/456`` both become ``/users/{id}``.
    """
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path:
        return "/"
    parts = path.split("/")
    normalized = [normalize_segment(p) if p else p for p in parts]
    return "/".join(normalized) or "/"


def path_signature(method: str, url: str) -> str:
    """A dedup key: method + normalized path + sorted query keys.

    Ensures the crawler fetches one representative of ``/users/{id}`` rather than
    every concrete id, which bounds the crawl naturally.
    """
    parsed = urlparse(url)
    query_keys = sorted(
        kv.split("=", 1)[0] for kv in parsed.query.split("&") if kv
    )
    return f"{method.upper()} {normalize_path(parsed.path)}?{','.join(query_keys)}"


def same_host(url: str, base_host: str | None) -> bool:
    """Return ``True`` if ``url`` is http(s) on the same host as the seed.

    This is the crawl-time scope fence: the crawler never leaves the (already
    allowlist-validated) target host.
    """
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and parsed.hostname == base_host


# -- HTML extraction ---------------------------------------------------------

# An attribute value in one of three forms: "double", 'single', or unquoted.
# HTML5 permits unquoted values, so all three must be handled.
_ATTR_VAL = r"""(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))"""

_LINK_RE = re.compile(r"\b(?:href|src)\s*=\s*" + _ATTR_VAL, re.I)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ACTION_RE = re.compile(r"\baction\s*=\s*" + _ATTR_VAL, re.I)
_METHOD_RE = re.compile(r"""\bmethod\s*=\s*["']?([a-zA-Z]+)""", re.I)
_INPUT_NAME_RE = re.compile(
    r"<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*" + _ATTR_VAL, re.I
)
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:")


def _attr_value(match: re.Match[str]) -> str:
    """Return the matched attribute value across the quoted/unquoted alternatives."""
    return next((g for g in match.groups() if g is not None), "")


@dataclass
class FormSpec:
    """A discovered HTML form."""

    method: str
    url: str
    names: list[str] = field(default_factory=list)


def extract_links(html: str, base_url: str) -> list[str]:
    """Return absolute URLs from ``href`` / ``src`` attributes in ``html``."""
    links: list[str] = []
    seen: set[str] = set()
    for match in _LINK_RE.finditer(html):
        raw = _attr_value(match).strip().split("#", 1)[0]
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            continue
        absolute = urljoin(base_url, raw)
        if absolute not in seen:
            seen.add(absolute)
            links.append(absolute)
    return links


def extract_forms(html: str, base_url: str) -> list[FormSpec]:
    """Return the forms in ``html`` (method, absolute action URL, input names)."""
    forms: list[FormSpec] = []
    for attrs, body in _FORM_RE.findall(html):
        action_match = _ACTION_RE.search(attrs)
        action = _attr_value(action_match) if action_match else ""
        url = urljoin(base_url, action) if action else base_url
        method_match = _METHOD_RE.search(attrs)
        method = (method_match.group(1).upper() if method_match else "GET")
        names = [_attr_value(m) for m in _INPUT_NAME_RE.finditer(body)]
        forms.append(FormSpec(method=method, url=url, names=names))
    return forms
