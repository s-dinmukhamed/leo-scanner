"""Compatibility facade for the process-wide Leo server runtime.

The server bootstrap installs one :class:`EngineRuntime` before importing tool
modules. Existing imports from ``server.state`` continue to resolve to those
same singleton objects.
"""

from __future__ import annotations

from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from .runtime import EngineRuntime

__all__ = [
    'settings',
    '_configure_evasion',
    'mcp',
    'scope_guard',
    'role_manager',
    '_crawler',
    '_discovery_runner',
    '_jsrecon_analyzer',
    '_jsrecon_runner',
    '_exposure_checker',
    '_exposure_runner',
    'job_manager',
    '_BACKGROUND_TASKS',
    'access_control_agent',
    'verifier',
    'bola_agent',
    'param_miner',
    'baseline_store',
    'correlation_engine',
    '_available_scanners',
    '_DEEP_SURFACE_SCANNERS',
    '_SLOW_SCANNERS',
    '_SCAN_PROFILES',
    '_pattern_store',
    '_scan_learner',
    '_deep_summaries',
    '_deep_in_progress',
    'pipeline_runner',
]

_runtime: EngineRuntime | None = None


def install_runtime(runtime: EngineRuntime) -> None:
    """Publish the process runtime under the historical state-module names."""
    global _runtime
    if _runtime is not None:
        if _runtime is runtime:
            return
        raise RuntimeError("Leo server runtime has already been installed")
    for name in __all__:
        globals()[name] = getattr(runtime, name)
    _runtime = runtime
