"""Project registry (multi-target config) — reconstruction stub.

The real module (``docs/MISSING_MODULES.md``) loaded a ``projects.yaml`` of named
targets and their per-target environment (scope tokens, proxy, creds). This stub
preserves :class:`ProjectRegistry` / :func:`project_environment` so the pipeline
and misc CLIs import and run against an empty registry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator, Optional

from ._recon_stub import stub_warn


class ProjectRegistry:
    """A collection of named projects loaded from YAML. Stub: always empty."""

    def __init__(self, projects: Optional[dict[str, Any]] = None) -> None:
        self._projects: dict[str, Any] = dict(projects or {})

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ProjectRegistry":
        stub_warn("projects", f"{path} not loaded — empty registry")
        return cls({})

    def get(self, name: str) -> Any:
        return self._projects.get(name)

    def values(self) -> Iterator[Any]:
        return iter(self._projects.values())

    def __iter__(self) -> Iterator[str]:
        return iter(self._projects)

    def __len__(self) -> int:
        return len(self._projects)


def project_environment(project: Any) -> dict[str, str]:
    """Return env vars for a project. Stub: no overrides."""
    stub_warn("projects", "project_environment is a no-op")
    return {}
