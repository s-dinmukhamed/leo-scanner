"""Config model for :mod:`leo.codescan` (reconstruction stub)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CodeScanConfig:
    """Config for the SAST runner (defaults = a no-op in the stub)."""

    rulesets: list[str] = field(default_factory=list)
    timeout: float = 120.0
    max_files: int = 0
