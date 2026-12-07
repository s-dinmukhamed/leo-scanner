"""puredns adapter -- wildcard-filtered DNS resolution for subdomain lists.

puredns resolves a list of candidate subdomains while automatically detecting
and filtering wildcard DNS records, producing a clean list of genuinely-live
hosts.  Supports both ``resolve`` mode (filter an existing list) and
``bruteforce`` mode (generate + resolve from a wordlist against a domain).

Homepage: https://github.com/d3mondev/puredns
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


_DEFAULT_RESOLVERS = "/usr/share/puredns/resolvers.txt"


class PurednsScanner(BaseScanner):
    """Wildcard-aware DNS resolution via puredns."""

    name = "puredns"
    category = "recon"
    binary = "puredns"
    install_hint = (
        "Install with: go install github.com/d3mondev/puredns/v2@latest"
    )
    default_timeout = 600
    # Needs an input file of candidate subdomains -- blanket set cannot derive.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Resolve or bruteforce subdomains with wildcard filtering.

        Options:
          * ``input_file`` (required for resolve mode): path to a file of
            candidate subdomains (one per line)
          * ``bruteforce``: when set to a domain string, use bruteforce mode
            with ``input_file`` as the wordlist against that domain
          * ``rate_limit``: queries per second (default 300)
          * ``resolvers``: path to a trusted resolver list
                           (default ``/usr/share/puredns/resolvers.txt``)
        """
        rate = options.get("rate_limit", 300)
        resolvers = options.get("resolvers") or _DEFAULT_RESOLVERS
        bruteforce_domain = options.get("bruteforce")
        input_file = options.get("input_file", "")

        if bruteforce_domain:
            # Bruteforce mode: wordlist + domain.
            wordlist = input_file or target
            cmd = [
                self.binary, "bruteforce",
                str(wordlist),
                str(bruteforce_domain),
            ]
        else:
            # Resolve mode: filter an existing subdomain list.
            if not input_file:
                raise ValueError(
                    "puredns resolve mode requires 'input_file' option "
                    "(a file of candidate subdomains)"
                )
            cmd = [
                self.binary, "resolve",
                str(input_file),
            ]

        cmd += [
            "-w", str(output_path),
            "--rate-limit", str(rate),
            "-r", str(resolvers),
            "-q",  # quiet -- suppress progress bars
        ]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse output -- one resolved hostname per line.

        Emits one INFO finding per resolved subdomain.
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            host = line.strip()
            if not host or host in seen:
                continue
            # Skip lines that are clearly not hostnames (progress msgs, errors).
            if " " in host or not ("." in host):
                continue
            seen.add(host)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=f"https://{host}",
                name=f"Resolved subdomain: {host}",
                description=(
                    f"puredns confirmed '{host}' resolves to a live IP "
                    "(wildcard-filtered). Not a wildcard catch-all."
                ),
                severity=Severity.INFO,
                tags=["recon", "subdomain", "dns-resolved", "wildcard-filtered"],
                remediation=(
                    "Confirm the subdomain is expected and in scope; "
                    "probe with httpx for live HTTP services."
                ),
                raw={"template-id": "puredns-resolved", "host": host},
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
