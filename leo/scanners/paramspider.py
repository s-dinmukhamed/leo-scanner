"""paramspider adapter — parameterized-URL mining from web archives.

paramspider: https://github.com/devanshbatham/ParamSpider

Like gau, it mines the Wayback archive — but keeps *only* URLs that carry query
parameters, which is precisely the injectable / IDOR-able surface (``?id=``,
``?order=``, ``?user=``). gau casts wider; paramspider concentrates on the
parameter set that feeds run_param_discovery / run_massassign / IDOR. Passive
(archive queries), so it joins the blanket auto-set and emits its URLs as a
structured ``endpoints_detail`` finding merged by ``surface``.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from ._harvest import target_host, urls_to_endpoints_detail
from .base import BaseScanner


class ParamSpiderScanner(BaseScanner):
    """Mine parameterized archived URLs for a domain via paramspider."""

    name = "paramspider"
    category = "discovery"
    binary = "paramspider"
    install_hint = (
        "Install with: pipx install paramspider "
        "(https://github.com/devanshbatham/ParamSpider) — needs the `-o` output flag."
    )
    default_timeout = 300

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Mine parameterized URLs for ``target``'s domain, written to ``output_path``.

        Optional ``options``:
          * ``subs``: include subdomains (default ``True``)
        """
        domain = target_host(target)
        cmd = [self.binary, "-d", domain, "-o", str(output_path)]
        if options.get("subs", True):
            cmd.append("-s")
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Fold the mined parameterized-URL list into one structured surface finding."""
        # paramspider writes URLs with a FUZZ placeholder in each parameter value;
        # the helper only reads parameter *names*, so the placeholder is harmless.
        detail, stats = urls_to_endpoints_detail(raw.splitlines(), target_host(target))
        # Keep only endpoints that actually carry parameters — that is paramspider's
        # whole point; a bare path here is gau's job.
        detail = [d for d in detail if d["params"]]
        if not detail:
            return []
        listing = sorted(f"{d['template']}?{'&'.join(d['params'])}" for d in detail)
        note = (
            f"paramspider mined {stats['in_scope']} archived URL(s) for "
            f"{target_host(target)} → {len(detail)} parameterized endpoint(s): "
            + ", ".join(listing[:40])
        )
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=target_host(target), endpoint=target,
            name="Parameterized surface mined (paramspider archive)",
            description=note,
            severity=Severity.INFO,
            tags=["recon", "paramspider", "surface", "archive", "parameters"],
            remediation=(
                "Every parameter that takes an identifier is an IDOR/injection "
                "candidate — enforce per-object authorization and input validation."
            ),
            raw={
                "template-id": "paramspider-surface",
                "endpoints": listing,
                "endpoints_detail": detail,
                "stats": stats,
            },
            oracle_type=OracleType.CONTRACT,
        )]
