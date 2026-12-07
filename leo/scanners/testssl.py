"""testssl.sh adapter — deep TLS/SSL posture.

The custom ``tlsaudit`` engine is a lightweight handshake check; testssl.sh is the
authoritative heavy scanner: protocol versions, cipher suites, ROBOT/Heartbleed/
downgrade, cert chain. Read-only handshakes only (no attack payloads). Parses
testssl's ``--jsonfile`` output, keeping the findings it rates MEDIUM and above.

Not in the blanket auto-set; the ULTRA fleet runs it (aimed at the origin IP when
one is resolved). testssl.sh: https://testssl.sh
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

#: testssl severity strings we surface (OK/INFO/DEBUG/WARN are dropped as noise).
_KEEP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class TestsslScanner(BaseScanner):
    """Run testssl.sh against a host:port and report TLS/SSL weaknesses."""

    name = "testssl"
    category = "tls"
    binary = "testssl.sh"
    install_hint = "Install with: brew install testssl (or clone github.com/drwetter/testssl.sh)."
    default_timeout = 900
    blanket_runnable = False  # the ultra fleet targets it at the resolved origin

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe ``target``'s TLS with testssl.sh, JSON to ``output_path``.

        Options:
          * ``port``: TLS port (default 443).
          * ``severity``: testssl ``--severity`` floor (default ``LOW``).
        """
        host = urlparse(target).hostname or target
        port = int(options.get("port", 443))
        return [
            self.binary,
            "--jsonfile", str(output_path),
            "--quiet",
            "--color", "0",
            "--warnings", "batch",
            "--severity", str(options.get("severity", "LOW")),
            f"{host}:{port}",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse testssl ``--jsonfile`` records into TLS findings (MEDIUM+ kept)."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        records = _records(data)
        findings: list[Finding] = []
        host = urlparse(target).hostname or target
        for rec in records:
            if not isinstance(rec, dict):
                continue
            sev = _KEEP.get(str(rec.get("severity", "")).upper())
            if sev is None or sev in (Severity.LOW,):
                # keep MEDIUM+; LOW/OK/INFO/WARN are hygiene noise for a finding stream
                continue
            fid = str(rec.get("id", "tls"))
            finding_txt = str(rec.get("finding", "")).strip()
            cves = [c for c in str(rec.get("cve", "")).split() if c.upper().startswith("CVE-")]
            ip_port = str(rec.get("ip") or rec.get("port") or host)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=host, host=host, endpoint=f"{host}:443",
                name=f"TLS: {fid} — {finding_txt[:100]}" if finding_txt else f"TLS: {fid}",
                description=finding_txt or f"testssl.sh flagged '{fid}' as {sev.value}.",
                severity=sev,
                cve_ids=cves,
                tags=["tls", "testssl", fid],
                remediation=(
                    "Disable deprecated protocols/weak ciphers and fix the certificate "
                    "chain per the testssl.sh finding."
                ),
                raw={"template-id": f"testssl-{fid}", "id": fid, "finding": finding_txt,
                     "severity": rec.get("severity"), "ip_port": ip_port},
                oracle_type=OracleType.BINARY,
            ))
        return findings


def _records(data: object) -> list:
    """testssl JSON is either a flat list of records or an object wrapping one."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("scanResult", "results", "findings"):
            val = data.get(key)
            if isinstance(val, list):
                # scanResult is a list of per-target objects each holding sections.
                out: list = []
                for entry in val:
                    if isinstance(entry, dict):
                        for v in entry.values():
                            if isinstance(v, list):
                                out.extend(v)
                return out or val
        # A single object that already looks like one record.
        if "severity" in data:
            return [data]
    return []
