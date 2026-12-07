"""The injectable LLM-client seam (interface only — no provider).

leo is fully autonomous and ships no model-backed client: correlation is the
deterministic rule engine. This module keeps only the tiny injectable interface
(:class:`LLMClient` — text in, a JSON object out) and a test double
(:class:`FakeLLMClient`), so the seam stays available for anyone who wants to plug
their own local model in, without leo depending on any external AI service.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Callable, Optional, Protocol, runtime_checkable

logger = logging.getLogger("leo.correlation_ai")

_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


@runtime_checkable
class LLMClient(Protocol):
    """Minimal text-in / JSON-out interface the correlation hook depends on."""

    def complete_json(
        self, *, system: str, prompt: str, max_tokens: int = 2048
    ) -> Optional[dict]:
        """Return the model's reply parsed as a JSON object, or ``None`` on any failure."""
        ...


def parse_json_object(text: str) -> Optional[dict]:
    """Parse a JSON object from model text, tolerating ```json fences. ``None`` if invalid."""
    if not text:
        return None
    stripped = _FENCE_RE.sub("", text.strip())
    try:
        data = json.loads(stripped)
    except (ValueError, json.JSONDecodeError):
        logger.debug("suppressed exception", exc_info=True)
        return None
    return data if isinstance(data, dict) else None


class FakeLLMClient:
    """Deterministic :class:`LLMClient` for tests. Returns a canned dict or a callable.

    Records every ``(system, prompt)`` it was called with so tests can assert the
    payload (e.g. that fingerprints are passed and no secret leaks into the prompt).
    """

    def __init__(
        self, response: "dict | None | Callable[[str, str], dict | None]"
    ) -> None:
        self._response = response
        self.calls: list[tuple[str, str]] = []

    def complete_json(
        self, *, system: str, prompt: str, max_tokens: int = 2048
    ) -> Optional[dict]:
        self.calls.append((system, prompt))
        if callable(self._response):
            return self._response(system, prompt)
        return self._response
