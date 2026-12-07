"""nomore403 adapter — 403 Forbidden bypass testing with 20+ techniques.

nomore403: https://github.com/devploit/nomore403

Active testing — probes a 403-returning URL with multiple bypass techniques:
method override headers (X-HTTP-Method-Override, X-Method-Override),
path mutations (/..;/admin, /.;/admin, //admin), protocol downgrades,
header injections (X-Forwarded-For, X-Original-URL, X-Rewrite-URL),
verb tampering (POST, PUT, TRACE), and URL encoding variants.
``blanket_runnable=False``: needs a specific 403-returning URL.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

# Parse nomore403 output lines: "[STATUS] Technique: description URL"
_LINE_RE = re.compile(
    r"\[?\s*(?P<status>\d{3})\s*\]?\s*(?P<technique>.+)",
)


class Nomore403Scanner(BaseScanner):
    """Bypass 403 restrictions via nomore403's multi-technique probing."""

    name = "nomore403"
    category = "discovery"
    binary = "nomore403"
    install_hint = (
        "Install with: go install github.com/devploit/nomore403@latest"
    )
    default_timeout = 120
    active_only = True
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe ``target`` (a 403-returning URL) with all bypass techniques.

        Optional options:
          * ``method``: HTTP method to use (default GET)
        """
        method = str(options.get("method", "GET")).upper()
        cmd = [
            self.binary,
            "-u", target,
            "-m", method,
        ]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse nomore403 stdout — each line shows technique + response status.

        Lines returning 200/30x when the original was 403 indicate a bypass.
        """
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        host = urlparse(target).hostname or ""

        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _LINE_RE.match(line)
            if not m:
                continue
            status = int(m.group("status"))
            technique = m.group("technique").strip()

            # Only report techniques that returned a success status
            if status not in (200, 201, 301, 302, 307, 308):
                continue

            key = f"{status}|{technique[:80]}"
            if key in seen:
                continue
            seen.add(key)

            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=target,
                name=f"403 Bypass ({status}): {technique[:100]}",
                description=(
                    f"nomore403 bypassed 403 restriction on {target} using: "
                    f"{technique}. Server returned HTTP {status}. "
                    "This indicates the access control is enforced at the wrong "
                    "layer (reverse proxy / path matching) and can be circumvented."
                ),
                severity=Severity.HIGH,
                cve_ids=[],
                tags=["403-bypass", "access-control", "a01", "confirmed"],
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
                    "https://cwe.mitre.org/data/definitions/284.html",
                ],
                remediation=(
                    "Enforce access control at the application layer, not the reverse "
                    "proxy. Normalize paths before authorization checks. Reject "
                    "method-override headers unless explicitly needed. Audit URL "
                    "rewrite rules for path traversal variants."
                ),
                raw={
                    "template-id": "nomore403-bypass",
                    "technique": technique,
                    "status_code": status,
                    "original_url": target,
                },
                oracle_type=OracleType.BINARY,
            ))
        return findings
