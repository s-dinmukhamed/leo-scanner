"""Insecure-deserialization probing — reconstruction stub.

The real scanner (``docs/MISSING_MODULES.md``) fired language-specific
deserialization gadgets (Java/PHP/Python/.NET, ysoserial-style) and confirmed via
OAST. This stub preserves :class:`DeserialScanner` so the advanced stage imports
and runs, but it sends no gadgets and finds nothing.
"""

from __future__ import annotations

from typing import Any

from ._recon_stub import StubResult, stub_warn


class DeserialScanner:
    """Stub deserialization scanner: no gadgets fired."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    async def run(self, *args: Any, **kwargs: Any) -> StubResult:
        stub_warn("deserial", "deserialization gadget probe disabled")
        return StubResult("deserial")
