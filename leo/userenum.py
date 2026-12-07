"""Username / account enumeration — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) probed login / reset / signup for
user-existence oracles (distinct responses or timing for valid vs invalid
accounts). This stub preserves the public surface so the detector, infra tool and
auth-flow stage import and run, but it probes nothing and reports no findings.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


def userenum_targets(*args: Any, **kwargs: Any) -> list[str]:
    """Select endpoints worth user-enumeration testing. Stub: none."""
    return []


async def scan_user_enum(target: str, urls: Any, *, target_host: str = "",
                         job_id: str = "", **kwargs: Any) -> tuple[list, dict]:
    """Probe for a user-existence oracle. Stub: ``([], stats)``."""
    stub_warn("userenum", "user-enumeration probe disabled")
    return [], {"ok": True, "skipped": "stub", "findings": 0}
