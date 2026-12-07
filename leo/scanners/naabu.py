"""naabu port-recon adapter.

A thin :class:`BaseScanner` over naabu that discovers which of the configured
allowlist ports are actually open, so the exposure engine only probes live services.
The engine can also run straight from a configured port list, so this binary is
optional.

naabu: https://github.com/projectdiscovery/naabu
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class NaabuScanner(BaseScanner):
    """Run naabu against allowlisted hosts/ports and report open services."""

    name = "naabu"
    category = "recon"
    binary = "naabu"
    install_hint = (
        "Install with: go install -v "
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest (or `brew install naabu`)."
    )
    default_timeout = 600

    def blanket_options(self) -> dict:
        """Supply the curated high-value service-port list for the automatic set.

        ``build_command`` refuses to run without an explicit ``ports`` (scope safety —
        never a full-range sweep). The orchestrator can't guess a port list, so without
        this the adapter ValueErrors on every ``full_scan``. The same curated
        :data:`DEFAULT_PORTS` the exposure engine uses (redis/mongo/postgres/docker/k8s
        panels …) is an explicit, bounded list — in the spirit of the safety guard.
        """
        from ..service_exposure.models import DEFAULT_PORTS

        return {"ports": ",".join(str(p) for p in DEFAULT_PORTS)}

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ONLY the host + ports passed in options (never a broad sweep).

        Options:
          * ``ports``: comma-separated port list (required — no full-range scans).
          * ``rate``: packets/second cap (default 100).
        """
        ports = options.get("ports")
        if not ports:
            raise ValueError("naabu adapter requires an explicit 'ports' list (scope safety).")
        # naabu requires a bare hostname/IP, not a full URL.
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname or target
        return [
            self.binary,
            "-host", host,
            # Skip ICMP/host-discovery probes: the target is already an allowlisted
            # reachable web host, and a blocked ICMP path makes naabu self-timeout
            # before it scans the curated service ports.
            "-Pn",
            "-p", str(ports),
            "-json",
            "-o", str(output_path),
            "-rate", str(options.get("rate", 100)),
            "-silent",
            "-disable-update-check",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse naabu JSONL (one ``{host,ip,port}`` per line) into recon findings."""
        findings: list[Finding] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(rec, dict):
                continue  # valid JSON but not an object — never crash the whole run
            host = rec.get("host") or rec.get("ip") or target
            port = rec.get("port")
            if port is None:
                continue
            findings.append(Finding(
                scanner=self.name, category=self.category, target=f"{host}:{port}",
                host=str(host), endpoint=f"{host}:{port}",
                name=f"Open port {port} on {host}",
                description=f"naabu found TCP port {port} open on {host}.",
                severity=Severity.INFO,
                tags=["recon", "naabu", "open-port", f"port-{port}"],
                remediation="Confirm the service should be network-reachable; firewall if not.",
                raw={"template-id": f"naabu-{host}-{port}", "port": port},
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
