"""amass adapter — passive subdomain enumeration via OWASP amass.

amass covers cert transparency + DNS brute + third-party APIs (VirusTotal,
SecurityTrails, Shodan passive) that subfinder / crt.sh often miss. Union'd with
subfinder in ``subdomain_enum`` to widen recall on obscure targets.

Homepage: https://github.com/owasp-amass/amass
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


class AmassScanner(BaseScanner):
    """Passively enumerate subdomains via OWASP amass."""

    name = "amass"
    category = "recon"
    binary = "amass"
    install_hint = (
        "Install with: go install -v "
        "github.com/owasp-amass/amass/v4/...@master "
        "(or `brew install amass`)."
    )
    default_timeout = 600
    # NOT in the blanket set — amass is slow (many API calls) and subfinder is the
    # cheaper default. Fired explicitly by ``subdomain_enum`` when tools=['amass']
    # or as third-source fallback.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Passive subdomain discovery.

        Optional options:
          * ``passive_only``: run only passive sources (default ``True``); ``False``
            enables active DNS bruteforce (much slower, sends DNS queries).
          * ``timeout_min``: amass's internal minutes-per-run ceiling (default 5).
        """
        domain = _domain(target)
        cmd = [self.binary, "enum", "-d", domain, "-json", str(output_path)]
        if options.get("passive_only", True):
            cmd.append("-passive")
        timeout_min = options.get("timeout_min", 5)
        cmd += ["-timeout", str(int(timeout_min))]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse amass JSONL — one Finding per unique discovered subdomain.

        amass emits `{"name":"host.example.com","domain":"example.com","addresses":[…],"sources":[…]}`
        per line. Older versions and edge cases may emit a bare hostname.
        """
        domain = _domain(target)
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            host: str = ""
            sources: list[str] = []
            addresses: list[str] = []
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    host = record.get("name") or record.get("host") or ""
                    src = record.get("sources") or record.get("source") or []
                    if isinstance(src, str):
                        src = [src]
                    sources = list(src)
                    addr = record.get("addresses") or []
                    if isinstance(addr, list):
                        for a in addr:
                            if isinstance(a, dict) and a.get("ip"):
                                addresses.append(a["ip"])
                            elif isinstance(a, str):
                                addresses.append(a)
                elif isinstance(record, str) and _HOSTNAME_RE.match(record):
                    host = record
            except json.JSONDecodeError:
                if _HOSTNAME_RE.match(line):
                    host = line
            if not host or host in seen:
                continue
            seen.add(host)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=f"https://{host}",
                name=f"Subdomain discovered: {host}",
                description=(
                    f"amass found '{host}' as a subdomain of {domain} "
                    f"via: {', '.join(sources) or 'passive sources'}."
                ),
                severity=Severity.INFO,
                tags=["recon", "subdomain", "passive"],
                remediation=(
                    "Confirm the subdomain is expected and in scope; "
                    "probe with httpx/katana for live services and attack surface."
                ),
                raw={
                    "template-id": "amass-subdomain",
                    "name": host,
                    "addresses": addresses,
                    "sources": sources,
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings


def _domain(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]
