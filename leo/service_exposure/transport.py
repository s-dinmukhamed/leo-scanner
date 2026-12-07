"""Probe transport — the only part that touches the network.

Separated from the classifiers so the whole engine is testable without sockets:
tests inject a :class:`MockServiceTransport` with canned responses, production uses
:class:`LiveServiceTransport` (asyncio sockets for raw TCP, httpx for HTTP).
"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod

from .models import RawResponse

logger = logging.getLogger("leo.service_exposure")


class ServiceTransport(ABC):
    """Sends a single benign probe to ``host:port`` and returns the raw response."""

    @abstractmethod
    async def tcp(self, host: str, port: int, payload: bytes, *,
                  read_limit: int = 65536, timeout: float = 5.0) -> RawResponse:
        ...

    @abstractmethod
    async def http(self, host: str, port: int, path: str, scheme: str, *,
                   timeout: float = 5.0) -> RawResponse:
        ...

    async def tcp_stream(self, host: str, port: int, payload: bytes, *,
                         read_limit: int = 262144, timeout: float = 8.0) -> RawResponse:
        """Like :meth:`tcp` but reads the FULL reply (until the peer closes, the limit,
        or the timeout) instead of a single segment. Needed for multi-message protocols
        whose reply spans several TCP segments (e.g. the PostgreSQL v3 handshake). The
        default delegates to :meth:`tcp` so mock/other transports keep working unchanged;
        :class:`LiveServiceTransport` overrides it with a real read loop."""
        return await self.tcp(host, port, payload, read_limit=read_limit, timeout=timeout)


class LiveServiceTransport(ServiceTransport):
    """Real network transport. Read-only: it sends only the probe payload given."""

    async def tcp(self, host: str, port: int, payload: bytes, *,
                  read_limit: int = 65536, timeout: float = 5.0) -> RawResponse:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("tcp connect %s:%s failed: %s", host, port, exc)
            return RawResponse(ok=False)
        try:
            if payload:
                writer.write(payload)
                await writer.drain()
            data = await asyncio.wait_for(reader.read(read_limit), timeout=timeout)
            return RawResponse(ok=True, data=data or b"")
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("tcp read %s:%s failed: %s", host, port, exc)
            return RawResponse(ok=False)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.TimeoutError):
                logger.debug("suppressed exception", exc_info=True)

    async def tcp_stream(self, host: str, port: int, payload: bytes, *,
                         read_limit: int = 262144, timeout: float = 8.0) -> RawResponse:
        """Read the whole reply. We send a protocol Terminate at the end of the payload,
        so a compliant peer closes the socket after answering → the read loop ends on EOF
        promptly; a stalled peer is bounded by ``timeout`` per read."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("tcp_stream connect %s:%s failed: %s", host, port, exc)
            return RawResponse(ok=False)
        chunks: list[bytes] = []
        try:
            if payload:
                writer.write(payload)
                await writer.drain()
            total = 0
            loop = asyncio.get_event_loop()
            deadline = loop.time() + timeout  # overall cap: a slow-drip peer can't hold us open
            while total < read_limit:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    chunk = await asyncio.wait_for(reader.read(65536), timeout=remaining)
                except asyncio.TimeoutError:
                    break  # peer went idle without closing — return what we have
                if not chunk:
                    break  # EOF — peer closed (Terminate)
                chunks.append(chunk)
                total += len(chunk)
        except OSError as exc:
            logger.debug("tcp_stream read %s:%s failed: %s", host, port, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.TimeoutError):
                logger.debug("suppressed exception", exc_info=True)
        data = b"".join(chunks)
        return RawResponse(ok=bool(data), data=data)

    async def http(self, host: str, port: int, path: str, scheme: str, *,
                   timeout: float = 5.0) -> RawResponse:
        import httpx

        url = f"{scheme}://{host}:{port}{path}"
        try:
            async with httpx.AsyncClient(verify=False, timeout=timeout,
                                         follow_redirects=False) as client:
                resp = await client.get(url)
            return RawResponse(ok=True, data=resp.content, status=resp.status_code)
        except httpx.HTTPError as exc:
            logger.debug("http GET %s failed: %s", url, exc)
            return RawResponse(ok=False)


class MockServiceTransport(ServiceTransport):
    """Deterministic transport for tests. Maps ``(host, port) -> RawResponse``.

    Records every ``(host, port)`` probed so tests can assert scope (nothing outside
    the allowlist is ever contacted) and that no write payload is sent.

    ``path_responses`` optionally distinguishes HTTP calls by path too (needed for a
    sig with an ``enrich_path`` — the initial probe and the enrichment GET hit the same
    host:port with different paths and must return different canned bodies). Checked
    first; falls back to the path-insensitive ``responses`` dict when no path match.
    """

    def __init__(
        self,
        responses: dict[tuple[str, int], RawResponse],
        path_responses: dict[tuple[str, int, str], RawResponse] | None = None,
    ) -> None:
        self._responses = responses
        self._path_responses = path_responses or {}
        self.contacted: list[tuple[str, int]] = []
        self.tcp_payloads: list[bytes] = []

    async def tcp(self, host: str, port: int, payload: bytes, *,
                  read_limit: int = 65536, timeout: float = 5.0) -> RawResponse:
        self.contacted.append((host, port))
        self.tcp_payloads.append(payload)
        return self._responses.get((host, port), RawResponse(ok=False))

    async def http(self, host: str, port: int, path: str, scheme: str, *,
                   timeout: float = 5.0) -> RawResponse:
        self.contacted.append((host, port))
        if (host, port, path) in self._path_responses:
            return self._path_responses[(host, port, path)]
        return self._responses.get((host, port), RawResponse(ok=False))
