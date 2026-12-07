"""Persistent knowledgebase models for the adaptive learning loop.

Every confirmed finding is a training example. Patterns accumulate across
engagements and are injected back into probers at the next scan.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LearnedPath(BaseModel):
    """A URL path worth probing, learned from a confirmed finding."""

    path: str
    hits: int = 1
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)
    max_severity: str = "low"
    sources: list[str] = Field(default_factory=list)

    def merge(self, other_source: str, severity: str) -> "LearnedPath":
        """Return an updated copy after seeing this path again."""
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        best = self.max_severity if sev_rank.get(self.max_severity, 0) >= sev_rank.get(severity, 0) else severity
        sources = list(dict.fromkeys(self.sources + [other_source]))[:20]
        return self.model_copy(update={
            "hits": self.hits + 1,
            "last_seen": _utcnow(),
            "max_severity": best,
            "sources": sources,
        })


class LearnedPattern(BaseModel):
    """A path prefix pattern that indicates a test/debug/internal router."""

    prefix: str
    hits: int = 1
    sources: list[str] = Field(default_factory=list)

    def merge(self, source: str) -> "LearnedPattern":
        sources = list(dict.fromkeys(self.sources + [source]))[:20]
        return self.model_copy(update={"hits": self.hits + 1, "sources": sources})


class LearnedSubdomainPattern(BaseModel):
    """A subdomain naming convention found in JS bundles (e.g. 'lesson-service')."""

    label: str
    hits: int = 1
    full_hostname_example: str = ""
    sources: list[str] = Field(default_factory=list)

    def merge(self, source: str) -> "LearnedSubdomainPattern":
        sources = list(dict.fromkeys(self.sources + [source]))[:20]
        return self.model_copy(update={"hits": self.hits + 1, "sources": sources})


class PatternStore(BaseModel):
    """Full accumulated knowledgebase. Grows across engagements."""

    version: int = 1
    updated_at: datetime = Field(default_factory=_utcnow)
    total_ingested: int = 0

    # Paths that were found (spec files, health endpoints, etc.) — probe these on every new target.
    spec_probe_paths: dict[str, LearnedPath] = Field(default_factory=dict)

    # URL path prefixes that indicate a test/debug/internal router.
    test_path_prefixes: dict[str, LearnedPattern] = Field(default_factory=dict)

    # Subdomain naming conventions worth trying on new targets.
    subdomain_patterns: dict[str, LearnedSubdomainPattern] = Field(default_factory=dict)

    # Full endpoint paths worth probing even without a spec (learned from broken-auth findings).
    probe_paths: dict[str, LearnedPath] = Field(default_factory=dict)

    def spec_probe_paths_list(self, min_hits: int = 1) -> list[str]:
        """Return learned spec paths, highest-hit first."""
        return [
            p.path for p in sorted(
                (p for p in self.spec_probe_paths.values() if p.hits >= min_hits),
                key=lambda x: -x.hits,
            )
        ]

    def test_path_prefixes_list(self, min_hits: int = 1) -> list[str]:
        """Return learned test-path prefixes, highest-hit first."""
        return [
            p.prefix for p in sorted(
                (p for p in self.test_path_prefixes.values() if p.hits >= min_hits),
                key=lambda x: -x.hits,
            )
        ]

    def probe_paths_list(self, min_hits: int = 1) -> list[str]:
        """Return learned probe paths for direct probing (no spec required)."""
        return [
            p.path for p in sorted(
                (p for p in self.probe_paths.values() if p.hits >= min_hits),
                key=lambda x: -x.hits,
            )
        ]

    def stats(self) -> dict:
        return {
            "total_ingested": self.total_ingested,
            "spec_probe_paths": len(self.spec_probe_paths),
            "test_path_prefixes": len(self.test_path_prefixes),
            "subdomain_patterns": len(self.subdomain_patterns),
            "probe_paths": len(self.probe_paths),
            "updated_at": self.updated_at.isoformat(),
        }
