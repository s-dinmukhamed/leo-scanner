"""HTML-form default-credential probe — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) parsed a login form and tried a
small default-credential list against it. This stub preserves the entry point
:func:`attempt_form_default_creds` so the auth-flow stage imports and runs, but
it performs no credential submission and reports no hit.
"""

from __future__ import annotations

from typing import Any, Optional

from ._recon_stub import stub_warn


async def attempt_form_default_creds(client: Any, url: str) -> Optional[dict]:
    """Return a hit dict on a successful default-cred login, else ``None``.

    Stub: always ``None`` (no attempt made).
    """
    stub_warn("formcreds", "default-credential form probe disabled")
    return None
