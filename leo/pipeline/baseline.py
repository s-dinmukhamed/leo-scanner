"""Baseline persistence: save/load the findings of a run, keyed for diffing."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional

from ..models import CorrelatedFinding
from .models import Baseline, BaselineFinding

logger = logging.getLogger("leo.pipeline")

_KEY_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _slug(key: str) -> str:
    """Filesystem-safe slug for a baseline key (e.g. a target URL or branch)."""
    return _KEY_RE.sub("_", key).strip("_") or "default"


class BaselineStore:
    """Stores one JSON baseline per key under ``base_dir``."""

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = Path(base_dir)

    def _path(self, key: str) -> Path:
        return self._base_dir / f"{_slug(key)}.json"

    def load(self, key: str) -> Optional[Baseline]:
        """Return the baseline for ``key``, or ``None`` if none has been saved."""
        path = self._path(key)
        if not path.exists():
            return None
        try:
            return Baseline.model_validate_json(path.read_text())
        except Exception as exc:  # corrupt baseline shouldn't crash a pipeline
            logger.warning("Ignoring unreadable baseline %s: %s", path, exc)
            return None

    def save(
        self,
        key: str,
        findings: list[CorrelatedFinding],
        commit: Optional[str] = None,
    ) -> Baseline:
        """Persist ``findings`` as the new baseline for ``key`` and return it."""
        baseline = Baseline(
            key=key,
            commit=commit,
            findings=[
                BaselineFinding(
                    fingerprint=f.fingerprint,
                    name=f.name,
                    severity=f.severity,
                    status=f.status,
                    endpoint=f.endpoint,
                    source=", ".join(f.sources),
                    priority_score=f.priority_score,
                )
                for f in findings
            ],
        )
        self._base_dir.mkdir(parents=True, exist_ok=True)
        self._path(key).write_text(baseline.model_dump_json(indent=2))
        logger.info("Saved baseline '%s' with %d finding(s).", key, len(findings))
        return baseline
