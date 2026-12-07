"""DNS resolution seam for the takeover engine.

Kept behind an injectable interface so the engine's logic is 100% hermetic
(tests inject :class:`MockDnsResolver`); :class:`LiveDnsResolver` is the network
seam (not unit-tested, like ``LiveTlsProbe`` / ``LiveServiceTransport``).
"""

from __future__ import annotations
import logging

import asyncio
import socket
from abc import ABC, abstractmethod


class DnsResolver(ABC):
    """Resolve the CNAME chain of a host and whether a host has an address record."""

    @abstractmethod
    async def cname_chain(self, host: str) -> list[str]:
        """Return the CNAME target(s) for ``host`` (lowercased, trailing dot stripped)."""

    @abstractmethod
    async def resolves(self, host: str) -> bool:
        """Return ``True`` if ``host`` has an A/AAAA record (i.e. is not dangling)."""


class LiveDnsResolver(DnsResolver):
    """Resolve via ``dig`` (reliable CNAME), falling back to the stdlib for A records.

    Network seam — not unit-tested. ``dig`` is present on virtually every pentest
    host; if it is missing the resolver degrades to "no CNAME found" so the engine
    skips honestly rather than crashing.
    """

    async def cname_chain(self, host: str) -> list[str]:
        out = await self._dig(host, "CNAME")
        return [line.rstrip(".").lower() for line in out]

    async def resolves(self, host: str) -> bool:
        if await self._dig(host, "A"):
            return True
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, socket.gethostbyname, host)
            return True
        except OSError:
            return False

    @staticmethod
    async def _dig(host: str, rtype: str) -> list[str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", rtype, host,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), 10)
        except (FileNotFoundError, asyncio.TimeoutError, OSError):
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        return [line.strip() for line in stdout.decode(errors="replace").splitlines() if line.strip()]


class MockDnsResolver(DnsResolver):
    """In-memory resolver for hermetic tests."""

    def __init__(self, cnames: dict[str, list[str]], resolving: set[str]) -> None:
        self._cnames = cnames
        self._resolving = resolving

    async def cname_chain(self, host: str) -> list[str]:
        return list(self._cnames.get(host, []))

    async def resolves(self, host: str) -> bool:
        return host in self._resolving
