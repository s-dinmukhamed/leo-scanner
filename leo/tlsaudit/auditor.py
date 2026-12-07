"""The TLS / transport-security audit engine.

For each allowlisted host it captures the TLS facts (via the injected probe) and
applies a pure policy: a handshake over a deprecated protocol, acceptance of a weak
cipher, or an invalid / expiring certificate each become a finding. Everything is
deterministic and re-derivable from the handshake (a BINARY oracle), so verification
confirms without re-probing. Strictly allowlist-fenced and read-only.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from ..scope_guard import AllowEntry
from .models import (
    CERT_EXPIRY_WARN_DAYS,
    DEPRECATED_PROTOCOLS,
    CertInfo,
    TlsAuditResult,
    TlsConnState,
    TlsScanConfig,
    cipher_is_high_risk,
    cipher_is_weak,
)
from .transport import TlsProbe

logger = logging.getLogger("leo.tlsaudit")


class TlsAuditor:
    """Audits allowlisted hosts' TLS configuration and certificates."""

    def __init__(
        self,
        probe: TlsProbe,
        allow: list[AllowEntry],
        *,
        now: datetime | None = None,
    ) -> None:
        self._probe = probe
        self._allow = allow
        self._now = now or datetime.now(timezone.utc)

    def _allowed(self, host: str) -> bool:
        return any(e.matches(host) for e in self._allow)

    async def run(self, job_id: str, target: str, config: TlsScanConfig) -> TlsAuditResult:
        started = time.monotonic()
        findings: list[Finding] = []
        probed = rejected = unreachable = 0

        for host in config.hosts:
            if not self._allowed(host):
                rejected += 1
                logger.warning("tlsaudit: host %s not in allowlist; skipping.", host)
                continue
            probed += 1
            state = await self._probe.probe(
                host, config.port,
                timeout=config.connect_timeout,
                check_weak_ciphers=config.check_weak_ciphers,
            )
            if not state.reachable:
                unreachable += 1
                continue
            findings.extend(self._evaluate(host, config.port, state))

        return TlsAuditResult(
            job_id=job_id, target=target, findings=findings,
            stats={
                "hosts_probed": probed, "findings": len(findings),
                "unreachable": unreachable, "rejected_out_of_scope": rejected,
                "duration_s": round(time.monotonic() - started, 3),
            },
        )

    # -- policy ------------------------------------------------------------

    def _evaluate(self, host: str, port: int, state: TlsConnState) -> list[Finding]:
        out: list[Finding] = []
        out += self._protocol_findings(host, port, state)
        out += self._cipher_findings(host, port, state)
        out += self._cert_findings(host, port, state)
        return out

    def _protocol_findings(self, host: str, port: int, state: TlsConnState) -> list[Finding]:
        weak = sorted(p for p in state.accepted_protocols if p in DEPRECATED_PROTOCOLS)
        if not weak:
            return []
        broken = any(p in ("SSLv2", "SSLv3") for p in weak)
        sev = Severity.HIGH if broken else Severity.MEDIUM
        return [self._finding(
            host, port, "tls-deprecated-protocol",
            f"Deprecated TLS/SSL protocol accepted ({', '.join(weak)})",
            f"The server completes a handshake over {', '.join(weak)}, deprecated by RFC 8996 "
            "and removed from PCI-DSS. A network attacker can force a downgrade to a weaker "
            "protocol and attack the session.",
            sev, ["weak-protocol"] + ([] if not broken else ["broken-protocol"]),
            "Disable SSLv3 and TLS 1.0/1.1; serve only TLS 1.2+ (prefer TLS 1.3).",
            markers=[f"protocol={p}" for p in weak],
            extra={"accepted_protocols": sorted(state.accepted_protocols), "weak_protocols": weak},
        )]

    def _cipher_findings(self, host: str, port: int, state: TlsConnState) -> list[Finding]:
        weak_name = state.weak_cipher_name or (
            state.negotiated_cipher if cipher_is_weak(state.negotiated_cipher) else ""
        )
        if not (state.accepts_weak_cipher or weak_name):
            return []
        name = weak_name or state.negotiated_cipher or "weak cipher"
        sev = Severity.HIGH if cipher_is_high_risk(name) else Severity.MEDIUM
        return [self._finding(
            host, port, "tls-weak-cipher",
            f"Weak TLS cipher accepted ({name})",
            f"The server completes a handshake using the weak cipher suite '{name}'. Weak "
            "ciphers (RC4, 3DES/SWEET32, EXPORT, NULL, anonymous DH) offer no or breakable "
            "confidentiality and enable downgrade attacks.",
            sev, ["weak-cipher"],
            "Disable RC4, 3DES, EXPORT, NULL and anonymous cipher suites; prefer AEAD "
            "(AES-GCM / ChaCha20-Poly1305) with forward secrecy.",
            markers=[f"cipher={name}"],
            extra={"weak_cipher": name, "negotiated_cipher": state.negotiated_cipher},
        )]

    def _cert_findings(self, host: str, port: int, state: TlsConnState) -> list[Finding]:
        cert = state.cert
        if cert is None:
            return []
        out: list[Finding] = []
        expired = cert.expired or (cert.not_after is not None and self._now > cert.not_after)
        if expired:
            out.append(self._cert_finding(
                host, port, "tls-cert-expired", "TLS certificate is expired", Severity.HIGH,
                "The presented certificate has expired. Clients see a hard TLS error, and the "
                "endpoint can no longer prove its identity — users are trained to click through "
                "the warning, enabling man-in-the-middle.",
                "Renew the certificate and automate rotation (e.g. ACME) before expiry.",
                cert,
            ))
        elif cert.not_after is not None and self._now + timedelta(days=CERT_EXPIRY_WARN_DAYS) >= cert.not_after:
            days = max(0, (cert.not_after - self._now).days)
            out.append(self._cert_finding(
                host, port, "tls-cert-expiring", f"TLS certificate expires soon ({days}d)",
                Severity.LOW,
                f"The certificate expires in {days} day(s). An expiry in production causes an "
                "outage and trains users to ignore TLS warnings.",
                "Renew now and automate rotation before the validity window closes.",
                cert,
            ))
        if cert.self_signed:
            out.append(self._cert_finding(
                host, port, "tls-cert-self-signed", "TLS certificate is self-signed",
                Severity.MEDIUM,
                "The certificate is self-signed, so clients cannot validate the server's "
                "identity against a trusted CA — indistinguishable from a man-in-the-middle.",
                "Use a certificate from a trusted CA (public or an internal PKI the clients trust).",
                cert,
            ))
        if not cert.hostname_match:
            out.append(self._cert_finding(
                host, port, "tls-cert-hostname-mismatch", "TLS certificate hostname mismatch",
                Severity.MEDIUM,
                "The certificate is not valid for the host it is served on, so clients cannot "
                "verify they are talking to the right server.",
                "Issue a certificate whose CN/SAN covers this hostname.",
                cert,
            ))
        return out

    # -- finding construction ---------------------------------------------

    def _cert_finding(
        self, host: str, port: int, tid: str, name: str, sev: Severity,
        description: str, remediation: str, cert: CertInfo,
    ) -> Finding:
        markers = []
        if cert.not_after is not None:
            markers.append(f"not_after={cert.not_after.date().isoformat()}")
        if cert.issuer:
            markers.append(f"issuer={cert.issuer}")
        return self._finding(
            host, port, tid, name, description, sev, ["certificate"], remediation,
            markers=markers, extra={"issuer": cert.issuer, "subject": cert.subject},
        )

    def _finding(
        self, host: str, port: int, tid: str, name: str, description: str,
        severity: Severity, extra_tags: list[str], remediation: str,
        *, markers: list[str], extra: dict,
    ) -> Finding:
        endpoint = f"{host}:{port}"
        return Finding(
            scanner="tlsaudit", category="transport-security",
            target=endpoint, host=host, endpoint=endpoint,
            name=name, description=description, severity=severity,
            cvss=severity.baseline_cvss,
            tags=["tls", "transport-security"] + extra_tags,
            remediation=remediation,
            raw={"template-id": tid, "port": port, **extra},
            # The handshake itself is deterministic, re-derivable proof → BINARY oracle.
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=markers),
        )
