"""Models and config for the TLS / transport-security audit engine.

Same philosophy as the other deterministic engines (``service_exposure``,
``jwtaudit``): the only network-derived input is a small bag of *facts* captured by
an injectable probe — which protocol versions complete a handshake, which cipher is
negotiated, and the leaf certificate's validity window — and the auditor's policy is
a **pure, fully testable function** of those facts. Tests inject a
:class:`MockTlsProbe`; production uses :class:`LiveTlsProbe`.

A handshake completed at a deprecated protocol (or with a weak cipher) IS the proof
— a deterministic BINARY oracle, like the captured ``service_exposure`` verdict — so
verification can confirm it without re-probing.

SECURITY: strictly read-only and scope-fenced. The probe does exactly what any HTTPS
client does — completes a TLS handshake — against allowlisted hosts only, and sends
no application data. Findings record protocol/cipher names and cert metadata only;
never private key material.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from ..models import Finding

#: Protocols treated as insecure when a server still completes a handshake over them.
#: TLS 1.0/1.1 are deprecated by RFC 8996 and removed from PCI-DSS; SSLv2/SSLv3 are
#: cryptographically broken (POODLE/DROWN).
DEPRECATED_PROTOCOLS: tuple[str, ...] = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
#: Protocols that are acceptable today.
MODERN_PROTOCOLS: tuple[str, ...] = ("TLSv1.2", "TLSv1.3")

#: Substrings that mark an OpenSSL cipher suite name as cryptographically weak.
#: ``DES`` matches both single-DES and ``3DES`` (64-bit block → SWEET32).
WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "NULL", "EXPORT", "EXP-", "RC4", "RC2", "DES", "MD5", "ADH", "AECDH", "ANON", "IDEA",
)
#: The weak tokens whose presence is *high* risk (full break / no real encryption),
#: as opposed to merely legacy (3DES → SWEET32, medium).
HIGH_RISK_CIPHER_TOKENS: tuple[str, ...] = (
    "NULL", "EXPORT", "EXP-", "RC4", "ADH", "AECDH", "ANON", "MD5",
)

#: Warn when a (valid) certificate expires within this many days.
CERT_EXPIRY_WARN_DAYS: int = 14


def cipher_is_weak(cipher: str) -> bool:
    """True if an OpenSSL cipher-suite name contains a weak-crypto token."""
    u = (cipher or "").upper()
    return any(tok in u for tok in WEAK_CIPHER_TOKENS)


def cipher_is_high_risk(cipher: str) -> bool:
    """True if the weak cipher offers no/broken encryption (vs merely legacy)."""
    u = (cipher or "").upper()
    return any(tok in u for tok in HIGH_RISK_CIPHER_TOKENS)


@dataclass
class CertInfo:
    """Leaf-certificate facts (metadata only — never private key material).

    ``expired`` / ``self_signed`` / ``hostname_match`` may be set directly by the
    probe (e.g. recovered from a verification error) or derived by the auditor from
    ``not_after`` against the audit clock.
    """

    subject: str = ""
    issuer: str = ""
    not_after: datetime | None = None
    self_signed: bool = False
    hostname_match: bool = True
    expired: bool = False  # known-expired (from a verify error), independent of not_after


@dataclass
class TlsConnState:
    """Facts observed by probing one host's TLS — the only network-derived input.

    The auditor's policy is a pure function of this object, so tests construct it
    directly via :class:`MockTlsProbe` and never open a socket.
    """

    reachable: bool = False
    #: Protocol versions that completed a handshake (e.g. ``{"TLSv1", "TLSv1.2"}``).
    accepted_protocols: set[str] = field(default_factory=set)
    #: Cipher negotiated by the strongest successful handshake (informational).
    negotiated_cipher: str = ""
    #: A weak-only cipher offer still completed a handshake (server accepts weak crypto).
    accepts_weak_cipher: bool = False
    #: Which weak cipher was accepted (for the finding); empty if none.
    weak_cipher_name: str = ""
    cert: CertInfo | None = None
    error: str = ""


class TlsScanConfig(BaseModel):
    """Scope + bounds for a TLS audit."""

    enabled: bool = False
    hosts: list[str] = Field(default_factory=list, description="Hosts to audit (allowlisted).")
    port: int = Field(default=443, ge=1, le=65535)
    connect_timeout: float = Field(default=7.0, gt=0)
    check_weak_ciphers: bool = Field(
        default=True, description="Send one extra weak-only cipher offer to detect weak-cipher support."
    )


class TlsAuditResult(BaseModel):
    """Output of a TLS audit."""

    job_id: str
    target: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    stats: dict = Field(default_factory=dict)
