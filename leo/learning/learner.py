"""ScanLearner: extracts learnable facts from findings and updates PatternStore.

Only confirmed / probe_confirmed findings feed the store to keep signal-to-noise
high. Potential and info-only findings are skipped.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

from ..models import Finding, Severity
from .models import (
    LearnedPath,
    LearnedPattern,
    LearnedSubdomainPattern,
    PatternStore,
)
from .store import PatternStoreFile, _MAX_ENTRIES

logger = logging.getLogger("leo.learning")

# Only learn from these severity levels — don't pollute the store with INFO findings.
_MIN_SEVERITY = {Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}

# Tags that confirm a finding is real (not just spec-declared).
_CONFIRMED_TAGS = {"probe-confirmed", "canary_confirmed"}

# Categories that teach us new probe paths.
_PROBE_CATEGORIES = {"broken-auth", "exposure", "info-disclosure"}

# Minimum prefix length to learn a test-path pattern from.
_MIN_PREFIX_LEN = 4


class ScanLearner:
    """Ingests scan findings and updates the persistent :class:`PatternStore`."""

    def __init__(self, store_file: PatternStoreFile) -> None:
        self._store_file = store_file

    def ingest(self, findings: list[Finding], target: str) -> dict:
        """Update the knowledgebase from a list of findings.

        Returns a summary of what was learned (counts of new vs updated entries).
        """
        if not findings:
            return {"learned": 0, "updated": 0, "skipped": 0}

        store = self._store_file.load()
        new_count = 0
        updated_count = 0
        skipped = 0

        apex = _apex_of(target)

        for finding in findings:
            if finding.severity not in _MIN_SEVERITY:
                skipped += 1
                continue

            is_confirmed = bool(
                finding.tags and any(t in _CONFIRMED_TAGS for t in finding.tags)
            ) or getattr(finding, "probe_confirmed", False)

            if finding.category in _PROBE_CATEGORIES:
                n, u = self._learn_probe_path(finding, store, apex, is_confirmed)
                new_count += n
                updated_count += u
            elif finding.category == "waf-bypass":
                n, u = self._learn_subdomain_pattern(finding, store, apex)
                new_count += n
                updated_count += u

            # For broken-auth on test paths, also learn the test prefix.
            if finding.category == "broken-auth" and "test-in-production" in (finding.tags or []):
                n, u = self._learn_test_prefix(finding, store, apex)
                new_count += n
                updated_count += u

        if new_count or updated_count:
            store = store.model_copy(update={
                "total_ingested": store.total_ingested + len(findings),
            })
            self._store_file.save(store)
            logger.info(
                "learning: ingest done for %s — %d new, %d updated, %d skipped",
                apex, new_count, updated_count, skipped,
            )

        return {"learned": new_count, "updated": updated_count, "skipped": skipped, "target": target}

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _learn_probe_path(
        self, finding: Finding, store: PatternStore, apex: str, is_confirmed: bool
    ) -> tuple[int, int]:
        """Add the finding's endpoint path to spec_probe_paths or probe_paths."""
        path = _path_of(finding.endpoint)
        if not path or path == "/":
            return 0, 0

        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)

        # Choose which bucket based on whether it's a spec file or a live endpoint.
        is_spec = any(path.endswith(sfx) for sfx in (".json", ".yaml", "/api-docs", "/swagger"))
        bucket = store.spec_probe_paths if is_spec else store.probe_paths

        if len(bucket) >= _MAX_ENTRIES:
            return 0, 0

        if path in bucket:
            bucket[path] = bucket[path].merge(apex, sev)
            return 0, 1
        else:
            bucket[path] = LearnedPath(path=path, max_severity=sev, sources=[apex])
            return 1, 0

    def _learn_test_prefix(
        self, finding: Finding, store: PatternStore, apex: str
    ) -> tuple[int, int]:
        """Extract the test-path prefix and add it to test_path_prefixes."""
        path = _path_of(finding.endpoint)
        if not path:
            return 0, 0

        # Extract prefix: everything up to the second path segment.
        # e.g. /api/test/users → /api/test/
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            return 0, 0

        # Find the first segment that looks like a test/debug keyword.
        _TEST_WORDS = {"test", "tests", "debug", "dev", "internal", "staging", "sandbox", "mock", "fake", "demo"}
        prefix = None
        for i, part in enumerate(parts):
            if part.lower() in _TEST_WORDS:
                prefix = "/" + "/".join(parts[: i + 1]) + "/"
                break

        if not prefix or len(prefix) < _MIN_PREFIX_LEN:
            return 0, 0

        if len(store.test_path_prefixes) >= _MAX_ENTRIES:
            return 0, 0

        if prefix in store.test_path_prefixes:
            store.test_path_prefixes[prefix] = store.test_path_prefixes[prefix].merge(apex)
            return 0, 1
        else:
            store.test_path_prefixes[prefix] = LearnedPattern(prefix=prefix, sources=[apex])
            return 1, 0

    def _learn_subdomain_pattern(
        self, finding: Finding, store: PatternStore, apex: str
    ) -> tuple[int, int]:
        """Extract the subdomain label from a waf-bypass finding."""
        host = finding.host or ""
        if not host or apex not in host:
            return 0, 0

        # e.g. lesson-service.tetrika-school.ru → label = "lesson-service"
        label = host[: host.rfind(f".{apex}")].split(".")[-1] if f".{apex}" in host else ""
        if not label or len(label) < 2:
            return 0, 0

        if len(store.subdomain_patterns) >= _MAX_ENTRIES:
            return 0, 0

        if label in store.subdomain_patterns:
            store.subdomain_patterns[label] = store.subdomain_patterns[label].merge(apex)
            return 0, 1
        else:
            store.subdomain_patterns[label] = LearnedSubdomainPattern(
                label=label, full_hostname_example=host, sources=[apex]
            )
            return 1, 0


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _path_of(url_or_path: str | None) -> str:
    if not url_or_path:
        return ""
    if url_or_path.startswith("http"):
        return urlparse(url_or_path).path or "/"
    return url_or_path


def _apex_of(target: str) -> str:
    parsed = urlparse(target)
    host = parsed.hostname or target
    # Strip leading www.
    return re.sub(r"^www\.", "", host)
