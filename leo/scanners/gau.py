"""gau adapter — passive URL harvest from web archives (getallurls).

gau: https://github.com/lc/gau

Pulls every URL a domain (and its subdomains) ever exposed from Wayback,
CommonCrawl, OTX and URLScan. This is *not* a crawl — it surfaces routes a live
crawler physically cannot reach: endpoints since removed from the UI, an old
``/api/v1`` still answering behind a shipped ``/v2``, leftover debug URLs, and
parameters no longer linked anywhere. Those historical routes are exactly where
the authenticated access-control bugs hide, and feeding them into the surface is
the direct fix for the "authed_recrawl found nothing" empty-hunt.

Passive (read-only archive queries), so it runs in the blanket auto-set. Its URLs
are emitted as a structured ``endpoints_detail`` finding so ``surface`` merges them
into the endpoint map (see :mod:`scanners._harvest` and ``surface._STRUCTURED_SOURCES``).
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from ._harvest import target_host, urls_to_endpoints_detail
from .base import BaseScanner

#: Extensions that are never an attack surface — drop them at the source so the
#: archive's static-asset noise doesn't dominate the URL list.
_BLACKLIST = "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,pdf,swf,webp,map"


class GauScanner(BaseScanner):
    """Harvest archived URLs for a domain via gau and map them as surface."""

    name = "gau"
    category = "discovery"
    binary = "gau"
    install_hint = (
        "Install with: go install github.com/lc/gau/v2/cmd/gau@latest."
    )
    default_timeout = 300

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Harvest archived URLs for ``target``'s domain (streams to stdout).

        Optional ``options``:
          * ``providers``: comma-separated archive sources
            (default ``wayback,commoncrawl,otx,urlscan``)
          * ``include_subs``: include subdomains (default ``True``)
          * ``blacklist``: comma-separated extensions to drop at the source
        """
        domain = target_host(target)
        cmd = [
            self.binary,
            domain,
            "--providers", str(options.get("providers", "wayback,commoncrawl,otx,urlscan")),
            "--blacklist", str(options.get("blacklist", _BLACKLIST)),
            "--threads", "5",
        ]
        if options.get("include_subs", True):
            cmd.append("--subs")
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Fold the harvested URL list into one structured surface finding."""
        detail, stats = urls_to_endpoints_detail(raw.splitlines(), target_host(target))
        if not detail:
            return []
        listing = sorted(f"{d['method']} {d['template']}" for d in detail)
        note = (
            f"gau harvested {stats['raw']} archived URL(s) for {target_host(target)} "
            f"({stats['in_scope']} in-scope) → {stats['unique']} unique endpoint(s)"
            + (f", capped to {stats['emitted']}" if stats["unique"] > stats["emitted"] else "")
            + ". These are routes a live crawler misses (removed/old-version/debug): "
            + ", ".join(listing[:40])
        )
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=target_host(target), endpoint=target,
            name="Attack surface mapped (gau archive harvest)",
            description=note,
            severity=Severity.INFO,
            tags=["recon", "gau", "surface", "archive"],
            remediation=(
                "Confirm each archived route is intended and enforces authentication "
                "and per-object authorization — old/removed endpoints often don't."
            ),
            raw={
                "template-id": "gau-surface",
                "endpoints": listing,
                "endpoints_detail": detail,
                "stats": stats,
            },
            oracle_type=OracleType.CONTRACT,
        )]
