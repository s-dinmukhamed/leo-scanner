"""Deep-scan package facade.

``deepscan`` was a single 9k-line module; it is being carved into a package
(``orchestrator`` + ``constants`` / ``findings`` / ``helpers`` / ``contract`` /
``stages/``). This ``__init__`` is the **compatibility facade**: every symbol that
external code imported as ``leo.deepscan.<name>`` still resolves here, so callers in
``server.py`` / ``cli.py`` / ``ultrascan.py`` / tests keep working unchanged while the
internals move.

Public names travel via ``from .orchestrator import *`` (gated by ``orchestrator.__all__``).
Underscore helpers/stages that external callers still import are re-exported **explicitly**
below — ``import *`` never carries underscore names, so this list is the single source of
truth for the preserved private surface. As a symbol moves out of ``orchestrator`` into a
sibling module, update the ``from .orchestrator import`` line to point at the new module;
the external import path (``leo.deepscan.<name>``) does not change.

``import httpx`` is deliberate: ``tests/test_captcha_gate_bypass.py`` patches
``leo.deepscan.httpx.AsyncClient``. Keeping ``httpx`` resolvable on the package keeps
that monkeypatch pointed at the shared global module object every stage's
``httpx.AsyncClient(...)`` observes.
"""

from __future__ import annotations

import httpx  # noqa: F401  — preserves leo.deepscan.httpx patch target (see docstring)

from .orchestrator import *  # noqa: F401,F403  — public names via orchestrator.__all__

# Explicit private re-exports — the preserved ``leo.deepscan.<name>`` surface.
# Callers: server.py, cli.py, tests (see docs/plan). Never remove without updating them.
from .findings import (  # noqa: F401  — moved in C3
    _behind_login_no_session_finding,
    _behind_login_untested_finding,
    _email_verify_bypass_finding,
)
from .helpers import (  # noqa: F401  — moved in C5
    _detect_graphql_url,
    _detect_profile_update_pair,
    _discover_oauth_client_id,
    _fetch_home_and_js,
)
from .stages.injection import _stage_ssrf_post_body  # noqa: F401  — moved in C6
from .stages.auth_flow import _stage_webhook_audit  # noqa: F401  — moved in C12
from .stages.headers_misc import (  # noqa: F401  — moved in C13
    _stage_captcha_gate_bypass,
    _stage_security_headers,
)
from .orchestrator import (  # noqa: F401
    _admin_panel_discovery,
    _all_hosts_from_job,
)
