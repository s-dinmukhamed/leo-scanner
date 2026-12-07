"""Correlation support package.

The deterministic rule engine is the sole source of truth for correlation. This
package no longer ships any LLM-backed hook — only the injectable
:class:`LLMClient` seam (and a test double) plus the deterministic
platform-fingerprint playbooks in :mod:`.platform_fingerprint`.
"""

from .client import FakeLLMClient, LLMClient, parse_json_object

__all__ = [
    "LLMClient",
    "FakeLLMClient",
    "parse_json_object",
]
