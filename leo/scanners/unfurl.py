"""unfurl adapter — URL decomposition and analysis.

unfurl: https://github.com/tomnomnom/unfurl

Decomposes a list of URLs into their constituent parts (parameter keys, values,
domains, paths, apex domains) and deduplicates. Pairs with gau/paramspider/gospider
output: feed it a file of URLs and extract just the unique parameter names (to
understand the parameter surface), unique domains (scope mapping), or unique paths
(content discovery). The ``keys`` mode is the primary use — it reveals the full
parameter namespace the target exposes, which feeds run_param_discovery and
injection targeting.

Requires caller-supplied input (URL file), so ``blanket_runnable`` is ``False``.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class UnfurlScanner(BaseScanner):
    """Decompose and analyse a URL list via unfurl."""

    name = "unfurl"
    category = "discovery"
    binary = "unfurl"
    install_hint = (
        "Install with: go install github.com/tomnomnom/unfurl@latest."
    )
    default_timeout = 60
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Decompose URLs from a file, writing unique items to ``output_path``.

        Required ``options``:
          * ``input_file``: path to a file containing one URL per line

        Optional ``options``:
          * ``mode``: decomposition mode — keys, values, domains, paths, apexes
                     (default ``keys``)
        """
        input_file = options.get("input_file")
        if not input_file:
            raise ValueError("unfurl requires 'input_file' option (file of URLs)")
        mode = str(options.get("mode", "keys"))
        return [
            "bash", "-c",
            f"cat {input_file} | {self.binary} -u {mode} | sort -u | tee {output_path}",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse unique items (one per line) into a summary INFO finding."""
        items = sorted(set(line.strip() for line in raw.splitlines() if line.strip()))
        if not items:
            return []
        listing = items[:200]
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=target, endpoint=target,
            name=f"URL decomposition ({len(items)} unique items — unfurl)",
            description=(
                f"unfurl extracted {len(items)} unique item(s) from the URL corpus "
                f"for {target}: " + ", ".join(listing[:50])
                + (f" ... and {len(items) - 50} more" if len(items) > 50 else "")
            ),
            severity=Severity.INFO,
            tags=["recon", "unfurl", "surface", "parameters"],
            remediation=(
                "Review the extracted parameter keys/domains/paths for sensitive "
                "names (id, token, secret, admin, debug) that indicate injectable "
                "or access-control-relevant surface."
            ),
            raw={
                "template-id": "unfurl-decomposition",
                "items": listing,
                "total": len(items),
            },
            oracle_type=OracleType.CONTRACT,
        )]
