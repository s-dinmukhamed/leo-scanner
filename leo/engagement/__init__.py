"""Persistent engagement state shared by multiple scan jobs.

The scanner-facing job store remains the source of truth for one concrete run.
This package adds the longer-lived campaign memory used to resume a target over
multiple jobs/days without treating blocked or partial probes as clean.
"""

from .memory import EngagementMemory, canonical_target, scope_key_from_tokens

__all__ = ["EngagementMemory", "canonical_target", "scope_key_from_tokens"]
