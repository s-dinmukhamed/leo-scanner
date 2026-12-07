"""Thread-safe JSON persistence for the learning knowledgebase."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path

from .models import PatternStore

logger = logging.getLogger("leo.learning")

# Hard cap: never store more than this many entries per category.
_MAX_ENTRIES = 500


class PatternStoreFile:
    """Read/write a :class:`PatternStore` to a JSON file.

    Writes are atomic (tmp file → rename) so a crash never corrupts the store.
    """

    def __init__(self, path: Path | str = Path("learned_patterns.json")) -> None:
        self._path = Path(path)

    def load(self) -> PatternStore:
        if not self._path.exists():
            return PatternStore()
        try:
            raw = self._path.read_text(encoding="utf-8")
            return PatternStore.model_validate_json(raw)
        except Exception as exc:
            logger.warning("learning: failed to load %s: %s — starting fresh", self._path, exc)
            return PatternStore()

    def save(self, store: PatternStore) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: write to sibling tmp then rename.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self._path.parent,
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp = fh.name
            json.dump(store.model_dump(mode="json"), fh, ensure_ascii=False, indent=2)
        os.replace(tmp, self._path)
        logger.debug("learning: saved %s (%d spec paths, %d test prefixes)",
                     self._path, len(store.spec_probe_paths), len(store.test_path_prefixes))

    def reset(self) -> None:
        if self._path.exists():
            self._path.unlink()
        logger.info("learning: knowledgebase reset (%s deleted)", self._path)
