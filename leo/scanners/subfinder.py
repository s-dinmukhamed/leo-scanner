"""subfinder adapter — passive subdomain enumeration.

subfinder: https://github.com/projectdiscovery/subfinder
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

#: Guards the bare-hostname fallback below: subfinder's own error text (e.g. a
#: missing ``~/.config/subfinder/config.yaml``) is not JSON either, and without this
#: check it silently becomes a fake "discovered subdomain" instead of surfacing as
#: a failure.
_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


class SubfinderScanner(BaseScanner):
    """Passively enumerate subdomains via ProjectDiscovery subfinder."""

    name = "subfinder"
    category = "recon"
    binary = "subfinder"
    install_hint = (
        "Install with: go install -v "
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest "
        "(or `brew install subfinder`)."
    )
    default_timeout = 300

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Run passive subdomain discovery.

        Optional options:
          * ``rate_limit``: requests/second (default 10 — polite for passive sources)
          * ``resolvers``: path to custom resolver list
          * ``sources``: comma-separated data sources (e.g. ``"crtsh,hackertarget"``)
          * ``all_sources``: query all available sources (slower; default False)
        """
        domain = _domain(target)
        cmd = [
            self.binary,
            "-d", domain,
            "-oJ",                  # JSONL output (one record per subdomain)
            "-o", str(output_path),
            "-silent",
            "-nc",                  # no colour
            "-rl", str(options.get("rate_limit", 10)),
        ]
        if options.get("resolvers"):
            cmd += ["-rL", str(options["resolvers"])]
        if options.get("sources"):
            cmd += ["-s", str(options["sources"])]
        if options.get("all_sources"):
            cmd.append("-all")
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse subfinder JSONL — one Finding per discovered subdomain."""
        domain = _domain(target)
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                # older subfinder versions emit bare hostnames — but subfinder's own
                # error text (e.g. a missing config.yaml) lands here too, unquoted.
                # Only accept lines that are actually hostname-shaped.
                record = {"host": line} if _HOSTNAME_RE.match(line) else {}
            if not isinstance(record, dict):
                # valid JSON but not an object (e.g. a bare quoted hostname) —
                # treat a plain string as the host, otherwise skip.
                record = {"host": record} if isinstance(record, str) else {}
            host = record.get("host") or ""
            if not host or host in seen:
                continue
            seen.add(host)
            sources = record.get("source") or []
            if isinstance(sources, str):
                sources = [sources]
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=f"https://{host}",
                name=f"Subdomain discovered: {host}",
                description=(
                    f"subfinder found '{host}' as a subdomain of {domain} "
                    f"via: {', '.join(sources) or 'passive sources'}."
                ),
                severity=Severity.INFO,
                tags=["recon", "subdomain", "passive"],
                remediation=(
                    "Confirm the subdomain is expected and in scope; "
                    "probe with httpx/katana for live services and attack surface."
                ),
                # Constant template-id (nuclei convention): the host lives in the
                # `host`/`endpoint`/`record` fields, NOT the id. A per-host id like
                # `subfinder-<host>` reads as an FQDN and was being harvested back
                # as a phantom `subfinder-<host>` sibling by _all_hosts_from_job.
                raw={"template-id": "subfinder-subdomain", **record},
                oracle_type=OracleType.CONTRACT,
            ))
        return findings


def _domain(target: str) -> str:
    """Extract the bare domain from a URL or return the target if it's already one."""
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]
