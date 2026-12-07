"""gf adapter — pattern-based grep for interesting URL parameters.

gf: https://github.com/tomnomnom/gf

Filters a list of URLs for those matching known-interesting parameter patterns
(ssrf, redirect, lfi, sqli, xss, idor, ssti, etc.). Pairs with gau/paramspider
output: feed it a file of URLs and a pattern name, get back only the URLs whose
query parameters match that attack class. This concentrates the injectable surface
for the next stage (sqlmap, dalfox, SSRF probing) without manual grep.

Requires caller-supplied input (URL file + pattern name), so ``blanket_runnable``
is ``False`` — invoked from dedicated stages or operator request, not the auto-set.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class GfScanner(BaseScanner):
    """Pattern-grep a URL list for attack-class parameters via gf."""

    name = "gf"
    category = "discovery"
    binary = "gf"
    install_hint = (
        "Install with: go install github.com/tomnomnom/gf@latest "
        "(also install patterns: https://github.com/1ndianl33t/Gf-Patterns)."
    )
    default_timeout = 60
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Grep a URL file for a gf pattern, writing matches to ``output_path``.

        Required ``options``:
          * ``input_file``: path to a file containing one URL per line
          * ``pattern``: gf pattern name (ssrf, redirect, lfi, sqli, xss, idor, ssti, etc.)
        """
        input_file = options.get("input_file")
        if not input_file:
            raise ValueError("gf requires 'input_file' option (file of URLs)")
        pattern = options.get("pattern")
        if not pattern:
            raise ValueError("gf requires 'pattern' option (e.g. ssrf, redirect, lfi)")
        return [
            "bash", "-c",
            f"cat {input_file} | {self.binary} {pattern} | tee {output_path}",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse matched URLs — one INFO finding summarising all matches."""
        urls = sorted(set(line.strip() for line in raw.splitlines() if line.strip()))
        if not urls:
            return []
        listing = urls[:100]
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=target, endpoint=target,
            name="Interesting parameter URLs found (gf)",
            description=(
                f"gf matched {len(urls)} URL(s) against the requested pattern "
                f"for {target}: " + ", ".join(listing[:30])
                + (f" ... and {len(urls) - 30} more" if len(urls) > 30 else "")
            ),
            severity=Severity.INFO,
            tags=["recon", "gf", "parameters", "surface"],
            remediation=(
                "Each matched URL carries a parameter known to be interesting for "
                "the attack class — test for injection / SSRF / LFI / open-redirect."
            ),
            raw={
                "template-id": "gf-pattern-match",
                "matched_urls": listing,
                "total": len(urls),
            },
            oracle_type=OracleType.CONTRACT,
        )]
