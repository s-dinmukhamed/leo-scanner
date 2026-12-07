"""dnsx adapter — fast DNS resolution and enumeration.

dnsx: https://github.com/projectdiscovery/dnsx

Resolves a list of hostnames in bulk, returning A/AAAA/CNAME/MX/NS/TXT records as
structured JSON. Pairs with subfinder output: feed it discovered subdomains and get
back live DNS records — CNAME chains (subdomain-takeover candidates), MX (email
infra), internal-pointing A records (origin-IP discovery), and TXT (SPF/DKIM/
verification tokens that leak cloud provider identity).

Requires caller-supplied input (hostname file), so ``blanket_runnable`` is ``False``.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class DnsxScanner(BaseScanner):
    """Bulk DNS resolution and record enumeration via dnsx."""

    name = "dnsx"
    category = "recon"
    binary = "dnsx"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest "
        "(or `brew install dnsx`)."
    )
    default_timeout = 300
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Resolve hostnames from a file with full record-type enumeration.

        Required ``options``:
          * ``input_file``: path to a file containing one hostname per line

        Optional ``options``:
          * ``rate_limit``: queries per second (default 300)
          * ``resolvers``: path to a custom resolver file
          * ``query_type``: specific record type to query (a, aaaa, cname, mx, ns, txt)
                           — default queries all types
        """
        input_file = options.get("input_file")
        if not input_file:
            raise ValueError("dnsx requires 'input_file' option (file of hostnames)")
        cmd = [
            self.binary,
            "-l", str(input_file),
            "-resp",
            "-o", str(output_path),
            "-json",
            "-silent",
            "-rl", str(options.get("rate_limit", 300)),
        ]
        query_type = options.get("query_type")
        if query_type:
            # single record type
            cmd.append(f"-{query_type}")
        else:
            # all common record types
            cmd += ["-a", "-aaaa", "-cname", "-mx", "-ns", "-txt"]
        if options.get("resolvers"):
            cmd += ["-r", str(options["resolvers"])]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse dnsx JSONL — one INFO finding per resolved host with its records."""
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(record, dict):
                continue
            host = record.get("host") or ""
            if not host or host in seen:
                continue
            seen.add(host)

            # Collect resolved record types for the description
            parts: list[str] = []
            for rtype in ("a", "aaaa", "cname", "mx", "ns", "txt"):
                values = record.get(rtype)
                if values:
                    if isinstance(values, list):
                        parts.append(f"{rtype.upper()}: {', '.join(str(v) for v in values)}")
                    else:
                        parts.append(f"{rtype.upper()}: {values}")

            if not parts:
                continue

            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=host,
                name=f"DNS records resolved: {host}",
                description=(
                    f"dnsx resolved '{host}' — " + "; ".join(parts) + "."
                ),
                severity=Severity.INFO,
                tags=["recon", "dns", "dnsx"],
                remediation=(
                    "Review DNS records for dangling CNAMEs (subdomain takeover), "
                    "internal-pointing A records (origin IP exposure), and TXT "
                    "records leaking cloud-provider or verification tokens."
                ),
                raw={"template-id": "dnsx-resolved", **record},
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
