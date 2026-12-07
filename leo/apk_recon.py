"""Mobile-app (APK) recon — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) located a target's app-store
listings, pulled the APK (APKPure / APKMirror) and scanned it for hardcoded
secrets and internal endpoints. This stub preserves the public surface so the
standalone tool imports and runs, but it fetches nothing and finds nothing.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import stub_warn


def _find_app_store_links(*args: Any, **kwargs: Any) -> list[str]:
    return []


async def _check_apkpure(*args: Any, **kwargs: Any) -> Any:
    return None


async def _check_apkmirror(*args: Any, **kwargs: Any) -> Any:
    return None


def scan_content_for_secrets(*args: Any, **kwargs: Any) -> list:
    """Scan decompiled content for secrets. Stub: none."""
    return []


def extract_internal_endpoints(*args: Any, **kwargs: Any) -> list[str]:
    """Extract internal endpoints from app content. Stub: none."""
    return []


async def scan_local_apk_dir(*args: Any, **kwargs: Any) -> list:
    """Scan an already-extracted APK directory. Stub: none."""
    stub_warn("apk_recon", "APK recon disabled")
    return []
