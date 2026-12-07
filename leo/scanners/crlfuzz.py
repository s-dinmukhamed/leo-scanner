"""crlfuzz adapter — CRLF injection detection.

crlfuzz: https://github.com/dwisiswant0/crlfuzz

Active testing — probes target URLs with CRLF payloads (``%0d%0a``, ``%0a``,
``%0d``, etc.) in various injection points (path, query, headers) and reports
URLs where the injected header appears in the response. CRLF injection enables
header injection, response splitting, and cache poisoning.

Supports single-URL mode (``-u``) and bulk mode (``-l`` with a URL list file).
``blanket_runnable=False``: needs a concrete URL or URL list.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class CrlfuzzScanner(BaseScanner):
    """Detect CRLF injection via crlfuzz against a URL or URL list."""

    name = "crlfuzz"
    category = "injection"
    binary = "crlfuzz"
    install_hint = (
        "Install with: go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest"
    )
    default_timeout = 300
    active_only = True
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a crlfuzz scan.

        Optional options:
          * ``input_file``: file of URLs (one per line) — uses ``-l`` bulk mode
          * ``concurrency``: number of concurrent workers (default 25)
          * ``wordlist``: custom CRLF payload list
        """
        concurrency = int(options.get("concurrency", 25))
        cmd = [self.binary]
        if options.get("input_file"):
            cmd += ["-l", str(options["input_file"])]
        else:
            cmd += ["-u", target]
        cmd += [
            "-o", str(output_path),
            "-s",   # silent mode (suppress banner/info)
            "-c", str(concurrency),
        ]
        if options.get("wordlist"):
            cmd += ["-w", str(options["wordlist"])]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse crlfuzz output — one vulnerable URL per line."""
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            url = line.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            host = urlparse(url).hostname or ""
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=url,
                name=f"CRLF Injection: {url[:120]}",
                description=(
                    f"crlfuzz confirmed CRLF injection on {url}. "
                    "An attacker can inject arbitrary HTTP headers, potentially "
                    "enabling response splitting, cache poisoning, session fixation, "
                    "or XSS via header injection."
                ),
                severity=Severity.HIGH,
                cve_ids=[],
                tags=["crlf", "injection", "header-injection", "a03"],
                references=[
                    "https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
                    "https://cwe.mitre.org/data/definitions/93.html",
                ],
                remediation=(
                    "Strip or reject CR (\\r) and LF (\\n) characters from all user "
                    "input that flows into HTTP headers. Use framework-level header "
                    "setters that encode or reject control characters."
                ),
                raw={
                    "template-id": "crlfuzz-crlf-injection",
                    "vulnerable_url": url,
                },
                oracle_type=OracleType.CONTENT,
            ))
        return findings
