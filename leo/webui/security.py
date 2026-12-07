"""Secret redaction for product / tool output.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). :class:`Redactor`
scrubs a known set of secret values (scope tokens, the product token, the
Anthropic API key, any caller-supplied secrets) out of text before it leaves the
server, so a scan result can never echo a credential back to a client.
"""

from __future__ import annotations

from typing import Any, Iterable

_MASK = "***REDACTED***"
#: Secrets shorter than this are ignored — too likely to appear in normal text.
_MIN_LEN = 6


class Redactor:
    """Replace every known secret value with a fixed mask.

    Build with the secret *values* to scrub; call :meth:`redact` on a string
    (or a nested dict/list of strings) to get a copy with each secret masked.
    Empty, whitespace-only and very short secrets are skipped.
    """

    def __init__(self, secrets: Iterable[str]) -> None:
        cleaned: list[str] = []
        seen: set[str] = set()
        for s in secrets or ():
            s = (s or "").strip()
            if len(s) >= _MIN_LEN and s not in seen:
                seen.add(s)
                cleaned.append(s)
        # Longest first so a secret that contains another is masked whole.
        self._secrets = sorted(cleaned, key=len, reverse=True)

    def redact(self, value: Any) -> Any:
        """Return ``value`` with every known secret masked (same shape as input)."""
        if not self._secrets:
            return value
        if isinstance(value, str):
            return self._redact_str(value)
        if isinstance(value, dict):
            return {k: self.redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        if isinstance(value, tuple):
            return tuple(self.redact(v) for v in value)
        return value

    def _redact_str(self, text: str) -> str:
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, _MASK)
        return text
