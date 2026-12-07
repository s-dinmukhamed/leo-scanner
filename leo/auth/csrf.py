"""Dependency-free CSRF-token extraction for ``form_login``.

Many server-rendered apps (Yii, Django, Rails, Laravel, ASP.NET) reject a login
POST that doesn't echo back a one-time CSRF token that was planted on the login
page. The token lives either in a hidden ``<input>`` or in a ``<meta>`` tag, under
a framework-specific field name. This module finds it with a tiny HTML attribute
parser — no ``bs4``/``lxml`` dependency, mirroring how ``jsrecon`` stays regex-only.

The flow that uses this (``RoleManager._login_form``) is: GET the login page →
:func:`extract_csrf_token` → submit the token under its field name (carrying the
page's cookies forward, since frameworks pair the form token with a cookie).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

#: Hidden-input field names we recognise, in priority order (most specific first).
#: Covers Yii2 (`_csrf`), Django (`csrfmiddlewaretoken`), Rails (`authenticity_token`),
#: Laravel (`_token`), ASP.NET (`__RequestVerificationToken`) and common variants.
KNOWN_CSRF_FIELDS: tuple[str, ...] = (
    "_csrf",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "__RequestVerificationToken",
    "_token",
    "csrf_token",
    "csrfToken",
    "_csrf_token",
    "csrf",
)

_TAG_RE = re.compile(r"<(input|meta)\b([^>]*?)/?>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)        # attribute name
        (?:\s*=\s*                            # optional value
            (?:"([^"]*)"|'([^']*)'|([^\s"'>=`]+))
        )?""",
    re.VERBOSE,
)


@dataclass(frozen=True)
class CsrfToken:
    """A CSRF token plus the form-field name it must be submitted under."""

    field: str
    value: str


def _attrs(raw: str) -> dict[str, str]:
    """Parse an HTML tag's attribute string into a lowercase-keyed dict."""
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(raw):
        name = m.group(1).lower()
        value = m.group(2) or m.group(3) or m.group(4) or ""
        out[name] = value
    return out


def _iter_tags(html: str, tag: str) -> list[dict[str, str]]:
    """Return the parsed attribute dicts of every ``<tag ...>`` in ``html``."""
    return [
        _attrs(m.group(2))
        for m in _TAG_RE.finditer(html or "")
        if m.group(1).lower() == tag
    ]


def extract_csrf_token(html: str, *, field: Optional[str] = None) -> Optional[CsrfToken]:
    """Extract a CSRF token from a login page's HTML.

    With ``field`` set, only a hidden input of that exact name is accepted (lets an
    operator pin a non-standard field). Otherwise auto-detect, trying — in order —
    a hidden ``<input>`` whose name is in :data:`KNOWN_CSRF_FIELDS`, then a
    ``<meta name="csrf-token">`` pair (the field name comes from
    ``<meta name="csrf-param">`` when present, else defaults to ``_csrf``).

    Returns ``None`` when no token is found, so the caller can POST without one.
    """
    inputs = _iter_tags(html, "input")

    if field is not None:
        for attrs in inputs:
            if attrs.get("name") == field and attrs.get("value"):
                return CsrfToken(field=field, value=attrs["value"])
        return None

    by_name = {a.get("name"): a for a in inputs if a.get("name")}
    for candidate in KNOWN_CSRF_FIELDS:
        attrs = by_name.get(candidate)
        if attrs and attrs.get("value"):
            return CsrfToken(field=candidate, value=attrs["value"])

    # Fall back to the <meta> convention (Rails / Yii / Laravel SPA-style pages).
    metas = {a.get("name"): a.get("content", "") for a in _iter_tags(html, "meta") if a.get("name")}
    token = metas.get("csrf-token")
    if token:
        param = metas.get("csrf-param") or "_csrf"
        return CsrfToken(field=param, value=token)

    return None
