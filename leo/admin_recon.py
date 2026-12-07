"""Admin-surface recon — HTML discriminators.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). Provides the regexes
the verifier and write/upload stages use to tell three HTML bodies apart:

* :data:`_SPA_SHELL_RE`  — an empty single-page-app shell (a bogus 200 that a
  catch-all route serves for *every* path; NOT proof an admin panel exists).
* :data:`_ADMIN_LOGIN_RE` — a login/auth gate (the panel is protected, not open).
* :data:`_ADMIN_DASH_RE`  — affirmative admin-dashboard content (open panel).

Kept deliberately low-FP on ``_ADMIN_DASH_RE`` because a match there drives a
CONFIRMED verdict in :mod:`leo.verification.rules`.
"""

from __future__ import annotations

import re

#: Empty SPA shell: a root mount node with no content, or a JS-required notice.
_SPA_SHELL_RE = re.compile(
    r"""(<div\s+id=["'](?:root|app|__next|__nuxt|main)["']\s*>\s*</div>)"""
    r"""|(<noscript>[^<]*enable\s+JavaScript)"""
    r"""|(You\s+need\s+to\s+enable\s+JavaScript\s+to\s+run\s+this\s+app)""",
    re.IGNORECASE,
)

#: A login / authentication gate.
_ADMIN_LOGIN_RE = re.compile(
    r"""(type\s*=\s*["']?password)"""
    r"""|(\b(?:sign[\s-]?in|log[\s-]?in|please\s+log\s+in|authentication\s+required)\b)"""
    r"""|(name\s*=\s*["']?(?:password|passwd|login)["']?)""",
    re.IGNORECASE,
)

#: Affirmative admin-dashboard UI. Strong product markers, or a logout control
#: co-occurring with management nav — not generic words alone.
_ADMIN_DASH_RE = re.compile(
    r"""(\b(?:admin\s+dashboard|control\s+panel|user\s+management|site\s+administration"""
    r"""|wp-admin|django\s+administration|phpmyadmin|grafana|kibana|adminer)\b)"""
    r"""|((?:log[\s-]?out|sign[\s-]?out)[\s\S]{0,400}?\b(?:users?|settings|dashboard|roles?|permissions)\b)""",
    re.IGNORECASE,
)


def is_catchall_shell(body: str) -> bool:
    """True when ``body`` looks like an empty SPA catch-all shell (not real content)."""
    return bool(_SPA_SHELL_RE.search(body or ""))
