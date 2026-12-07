"""VRT / coverage loader — reconstruction stub.

The real loader (``docs/MISSING_MODULES.md``) read a Vulnerability Rating
Taxonomy and the scanner-coverage map, then resolved which VRT classes the
current toolchain covers (for the ultrascan coverage report). This stub returns
empty maps so ``ultrascan`` runs without a coverage overlay.
"""

from __future__ import annotations

from typing import Any

from .._recon_stub import stub_warn


def load_vrt() -> dict[str, Any]:
    """Load the Vulnerability Rating Taxonomy. Stub: empty."""
    stub_warn("coverage_map.loader", "VRT not loaded")
    return {}


def load_coverage() -> dict[str, Any]:
    """Load the scanner-coverage map. Stub: empty."""
    stub_warn("coverage_map.loader", "coverage map not loaded")
    return {}


def resolve(vrt: dict[str, Any], coverage: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolve covered vs uncovered VRT classes. Stub: ({}, {})."""
    return {}, {}
