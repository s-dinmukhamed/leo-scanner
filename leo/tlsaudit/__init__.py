"""TLS / transport-security audit engine.

Public surface:
  * :class:`TlsAuditor` — the engine (policy is a pure function of probed facts).
  * :class:`TlsScanConfig` / :class:`TlsAuditResult` — config + output.
  * :class:`TlsProbe` / :class:`LiveTlsProbe` / :class:`MockTlsProbe` — the network seam.

Detects deprecated protocols (SSLv3 / TLS 1.0 / 1.1), weak cipher suites
(RC4 / 3DES / EXPORT / NULL / anonymous), and certificate problems (expired,
self-signed, hostname mismatch). Deterministic BINARY oracle: the handshake is the
proof, so verification confirms findings without re-probing.
"""

from .auditor import TlsAuditor
from .models import (
    CERT_EXPIRY_WARN_DAYS,
    DEPRECATED_PROTOCOLS,
    MODERN_PROTOCOLS,
    WEAK_CIPHER_TOKENS,
    CertInfo,
    TlsAuditResult,
    TlsConnState,
    TlsScanConfig,
    cipher_is_high_risk,
    cipher_is_weak,
)
from .transport import LiveTlsProbe, MockTlsProbe, TlsProbe

TLS_AUDIT_SCANNER = "tlsaudit"

__all__ = [
    "TlsAuditor",
    "TlsScanConfig",
    "TlsAuditResult",
    "TlsConnState",
    "CertInfo",
    "TlsProbe",
    "LiveTlsProbe",
    "MockTlsProbe",
    "DEPRECATED_PROTOCOLS",
    "MODERN_PROTOCOLS",
    "WEAK_CIPHER_TOKENS",
    "CERT_EXPIRY_WARN_DAYS",
    "cipher_is_weak",
    "cipher_is_high_risk",
    "TLS_AUDIT_SCANNER",
]
