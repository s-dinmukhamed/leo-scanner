"""OAST collector clients.

An :class:`OastClient` mints unique per-request tokens, hands out the payload
domain to inject into a probe, and polls the self-hosted collector for callbacks.

Two implementations:

* :class:`MockOastClient` — in-memory, deterministic, used by the test-suite and
  by the demo. ``fire()`` simulates the vulnerable server calling back.
* The concrete interactsh-backed client (subprocess against ``interactsh-client``)
  is added with the standalone OOB engines (reset-poisoning / SSRF-metadata),
  since the *nuclei* path correlates OOB interactions internally and needs no
  Python client. Until then ``OastClient`` + the mock are the supported surface.

SECURITY: clients only ever talk to the self-hosted server in :class:`OastConfig`;
that config refuses public ``oast.*`` collectors (see :mod:`.models`).
"""

from __future__ import annotations
import logging

import uuid
from abc import ABC, abstractmethod

from .models import Interaction


class OastClient(ABC):
    """Abstract OAST collector: mint tokens, build payload domains, poll callbacks."""

    #: The bare collector host (e.g. ``oast.corp.internal``) payload domains hang off.
    server_host: str

    def new_token(self) -> str:
        """A unique, unguessable per-request correlation id (lowercase, DNS-safe)."""
        return uuid.uuid4().hex[:24]

    def payload_domain(self, token: str) -> str:
        """The domain to inject into a probe; a lookup of it proves the callback."""
        return f"{token}.{self.server_host}"

    def payload_url(self, token: str) -> str:
        """An http(s) payload URL form of the token domain."""
        return f"http://{self.payload_domain(token)}"

    @abstractmethod
    async def poll(self, token: str) -> list[Interaction]:
        """Return interactions observed for ``token`` (empty if none yet)."""

    async def self_test(self, *, poll_window: float = 4.0) -> bool:
        """Prove the collector is LIVE end-to-end, not merely configured/started.

        Mint a token, cause a DNS lookup of its payload domain (the authoritative collector
        logs the query even on NXDOMAIN), then poll for the echo. Returns ``False`` on any
        failure — a collector that started but cannot round-trip a callback (egress-filtered
        scanner, non-authoritative DNS, firewalled port) MUST read as unavailable so blind-class
        findings are flagged UNTESTED, never silently cleared. Fails safe (conservative): a
        false negative disables OOB (honest UNTESTED), never a false clean.
        """
        import asyncio
        import socket

        token = self.new_token()
        domain = self.payload_domain(token)
        loop = asyncio.get_running_loop()
        try:  # NXDOMAIN / timeout still means the DNS QUERY reached the authoritative collector
            await asyncio.wait_for(
                loop.run_in_executor(None, socket.getaddrinfo, domain, None), timeout=3.0
            )
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        waited = 0.0
        while waited < poll_window:
            await asyncio.sleep(0.75)
            waited += 0.75
            try:
                if await self.poll(token):
                    return True
            except Exception:
                return False
        return False


class MockOastClient(OastClient):
    """Deterministic in-memory collector for tests and the demo.

    Use :meth:`fire` to simulate the target performing an OOB callback for a token.
    """

    def __init__(self, server_host: str = "oast.test.internal") -> None:
        self.server_host = server_host
        self._hits: dict[str, list[Interaction]] = {}

    def fire(self, token: str, protocol: str = "dns", remote_address: str = "10.0.0.0") -> None:
        """Record a callback for ``token`` as if the vulnerable server reached out."""
        self._hits.setdefault(token, []).append(
            Interaction(correlation_id=token, protocol=protocol,
                        timestamp="1970-01-01T00:00:00Z", remote_address=remote_address)
        )

    async def poll(self, token: str) -> list[Interaction]:
        return list(self._hits.get(token, []))

    async def self_test(self, *, poll_window: float = 0.0) -> bool:
        """Deterministic: simulate the collector echoing its own probe token."""
        token = self.new_token()
        self.fire(token)
        return bool(await self.poll(token))
