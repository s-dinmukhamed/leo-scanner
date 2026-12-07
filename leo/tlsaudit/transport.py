"""TLS probe transport — the only part that touches the network.

Separated from the auditor's policy so the whole engine is testable without sockets:
tests inject a :class:`MockTlsProbe` with canned :class:`TlsConnState`s, production
uses :class:`LiveTlsProbe` (asyncio + the stdlib ``ssl`` module — no third-party
dependency). The live probe is read-only: it completes handshakes (what any HTTPS
client does) and reads the certificate; it sends no application data.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from .models import CertInfo, TlsConnState, cipher_is_weak

logger = logging.getLogger("leo.tlsaudit")

#: Protocol versions to probe, low → high, so the last success carries the strongest cipher.
_PROTO_VERSIONS: tuple[tuple[str, "ssl.TLSVersion"], ...] = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)

#: An explicit weak-only cipher list (offered to see whether the server accepts any).
_WEAK_CIPHER_OFFER = "RC4:3DES:DES-CBC3-SHA:DES:EXPORT:NULL:eNULL:aNULL:RC2:IDEA:MD5"

#: OpenSSL X509 verify codes we map to specific certificate problems.
_VERIFY_EXPIRED = {10}                 # X509_V_ERR_CERT_HAS_EXPIRED
_VERIFY_SELF_SIGNED = {18, 19}         # DEPTH_ZERO_SELF_SIGNED / SELF_SIGNED_IN_CHAIN


class TlsProbe(ABC):
    """Probes one ``host:port`` and returns the observed TLS facts."""

    @abstractmethod
    async def probe(
        self, host: str, port: int, *, timeout: float = 7.0, check_weak_ciphers: bool = True
    ) -> TlsConnState:
        ...


class LiveTlsProbe(TlsProbe):
    """Real TLS probe. Read-only: completes handshakes and reads the cert, nothing else."""

    async def probe(
        self, host: str, port: int, *, timeout: float = 7.0, check_weak_ciphers: bool = True
    ) -> TlsConnState:
        state = TlsConnState()
        for name, version in _PROTO_VERSIONS:
            cipher = await self._handshake(host, port, timeout, version=version)
            if cipher is not None:
                state.reachable = True
                state.accepted_protocols.add(name)
                if cipher:
                    state.negotiated_cipher = cipher  # last (highest proto) wins
        if not state.reachable:
            return state  # nothing answered TLS on this port

        if check_weak_ciphers:
            weak = await self._handshake(host, port, timeout, ciphers=_WEAK_CIPHER_OFFER)
            if weak is not None and (not weak or cipher_is_weak(weak)):
                state.accepts_weak_cipher = True
                state.weak_cipher_name = weak or "weak-cipher"

        state.cert = await self._capture_cert(host, port, timeout)
        return state

    async def _handshake(
        self, host: str, port: int, timeout: float, *,
        version: "ssl.TLSVersion | None" = None, ciphers: str | None = None,
    ) -> str | None:
        """Try one handshake; return the negotiated cipher name ("" if unknown), or None."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if version is not None:
            try:
                ctx.minimum_version = version
                ctx.maximum_version = version
            except (ValueError, OSError):
                return None  # this OpenSSL build refuses to offer the version at all
        # SECLEVEL=0 lets legacy protocols/ciphers be *offered* so we can detect server support.
        try:
            ctx.set_ciphers((ciphers or "ALL") + ":@SECLEVEL=0")
        except ssl.SSLError:
            logger.debug("suppressed exception", exc_info=True)
            return None
        writer = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                timeout=timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            negotiated = ssl_obj.cipher() if ssl_obj else None
            return negotiated[0] if negotiated else ""
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            logger.debug("tls handshake %s:%s (%s) failed: %s", host, port, version, exc)
            return None
        finally:
            await _close(writer)

    async def _capture_cert(self, host: str, port: int, timeout: float) -> CertInfo | None:
        """Read the leaf certificate; a verification error tells us what's wrong with it."""
        ctx = ssl.create_default_context()
        writer = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
                timeout=timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            return _cert_from_dict(ssl_obj.getpeercert() if ssl_obj else None)
        except ssl.SSLCertVerificationError as exc:
            return _cert_from_verify_error(exc)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            logger.debug("tls cert read %s:%s failed: %s", host, port, exc)
            return None
        finally:
            await _close(writer)


def _cert_from_dict(cert: dict | None) -> CertInfo | None:
    """Build a :class:`CertInfo` from a verified ``getpeercert()`` dict."""
    if not cert:
        return CertInfo()  # connected & verified but no detail exposed
    not_after = None
    raw = cert.get("notAfter")
    if raw:
        try:
            not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw), tz=timezone.utc)
        except (ValueError, OverflowError):
            not_after = None
    subject, issuer = _rdn(cert.get("subject")), _rdn(cert.get("issuer"))
    return CertInfo(
        subject=subject,
        issuer=issuer,
        not_after=not_after,
        self_signed=bool(subject) and subject == issuer,
        hostname_match=True,  # verified context already validated the hostname
    )


def _cert_from_verify_error(exc: ssl.SSLCertVerificationError) -> CertInfo:
    """Recover the certificate problem from a verification failure."""
    info = CertInfo()
    code = getattr(exc, "verify_code", None)
    msg = (getattr(exc, "verify_message", "") or str(exc)).lower()
    if code in _VERIFY_EXPIRED or "expired" in msg:
        info.expired = True
    if code in _VERIFY_SELF_SIGNED or "self signed" in msg or "self-signed" in msg:
        info.self_signed = True
    if "hostname mismatch" in msg or "ip address mismatch" in msg or "doesn't match" in msg:
        info.hostname_match = False
    return info


def _rdn(name: object) -> str:
    """Flatten ``getpeercert()``'s nested RDN tuples into ``k=v, ...``."""
    if not isinstance(name, (tuple, list)):
        return ""
    parts = [f"{k}={v}" for rdn in name for (k, v) in rdn if isinstance(rdn, (tuple, list))]
    return ", ".join(parts)


async def _close(writer) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await writer.wait_closed()
    except (OSError, ssl.SSLError, asyncio.TimeoutError):
        logger.debug("suppressed exception", exc_info=True)


class MockTlsProbe(TlsProbe):
    """Deterministic probe for tests. Maps ``(host, port) -> TlsConnState``.

    Records every ``(host, port)`` probed so tests can assert scope — nothing outside
    the allowlist is ever contacted.
    """

    def __init__(self, states: dict[tuple[str, int], TlsConnState]) -> None:
        self._states = states
        self.contacted: list[tuple[str, int]] = []

    async def probe(
        self, host: str, port: int, *, timeout: float = 7.0, check_weak_ciphers: bool = True
    ) -> TlsConnState:
        self.contacted.append((host, port))
        return self._states.get((host, port), TlsConnState(reachable=False))
