"""alterx adapter — subdomain permutation wordlist generation.

alterx: https://github.com/projectdiscovery/alterx

Passive — generates permuted subdomain candidates from a list of known
subdomains using pattern-based mutations (prefixes, suffixes, word swaps,
number increments). The output feeds into resolution tools (dnsx, httpx) to
discover subdomains that passive sources missed.

``blanket_runnable=False``: needs an input file of known subdomains.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class AlterxScanner(BaseScanner):
    """Generate permuted subdomain candidates via alterx."""

    name = "alterx"
    category = "recon"
    binary = "alterx"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/alterx/cmd/alterx@latest "
        "(or `brew install alterx`)."
    )
    default_timeout = 120
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Generate permuted subdomains from a known subdomain list.

        Optional options:
          * ``input_file``: file of known subdomains (one per line) — required
          * ``patterns``: path to a custom pattern file
          * ``enrich``: enable enrichment patterns (default True)
          * ``limit``: max permutations to generate
        """
        cmd = [self.binary]
        if options.get("input_file"):
            cmd += ["-l", str(options["input_file"])]
        else:
            # If no input file, treat target as a single subdomain via stdin
            # alterx reads from stdin when no -l is given; the orchestrator
            # pipes discovered subdomains. For CLI invocation, -l is expected.
            cmd += ["-l", "/dev/stdin"]
        cmd += ["-o", str(output_path)]
        if options.get("enrich", True):
            cmd.append("-en")
        if options.get("patterns"):
            cmd += ["-p", str(options["patterns"])]
        if options.get("limit"):
            cmd += ["-limit", str(options["limit"])]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse alterx output — one permuted subdomain per line.

        Emits a single summary finding with count and sample permutations.
        """
        if not raw.strip():
            return []
        lines = [line.strip() for line in raw.splitlines() if line.strip()]
        if not lines:
            return []

        sample = lines[:20]
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host="", endpoint="",
            name=f"Subdomain permutations generated: {len(lines)} candidates",
            description=(
                f"alterx generated {len(lines)} permuted subdomain candidates from "
                f"the known subdomain list for {target}. "
                f"Sample: {', '.join(sample[:10])}. "
                "Feed into dnsx/httpx for resolution to discover live subdomains "
                "that passive sources missed."
            ),
            severity=Severity.INFO,
            tags=["recon", "subdomain", "permutation", "wordlist"],
            remediation=(
                "This is a reconnaissance output, not a vulnerability. "
                "Resolve the generated candidates against DNS to discover "
                "additional attack surface."
            ),
            raw={
                "template-id": "alterx-permutations",
                "total_count": len(lines),
                "sample": sample,
            },
            oracle_type=OracleType.CONTRACT,
        )]
