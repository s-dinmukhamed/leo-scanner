"""hakoriginfinder adapter — origin IP discovery behind CDN/WAF.

hakoriginfinder: https://github.com/hakluke/hakoriginfinder

Passive/semi-active reconnaissance — compares the response of the target domain
to responses from candidate IPs (from certificate transparency, DNS history,
Shodan, Censys) to identify the real origin IP behind a CDN/WAF like Cloudflare,
Akamai, or AWS CloudFront. A discovered origin enables direct-IP scanning that
bypasses WAF restrictions entirely.

``blanket_runnable=False``: needs a host or a prepared host-file.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

# Parse hakoriginfinder output: "host [ip] [probability]"
_LINE_RE = re.compile(
    r"(?P<host>\S+)\s+\[(?P<ip>[0-9a-fA-F.:]+)\]\s+\[(?P<prob>\S+)\]"
)
_PROB_ORDER = {"definite": 4, "likely": 3, "possible": 2, "unlikely": 1}


class HakoriginfinderScanner(BaseScanner):
    """Discover origin IPs behind CDN/WAF via hakoriginfinder."""

    name = "hakoriginfinder"
    category = "recon"
    binary = "hakoriginfinder"
    install_hint = (
        "Install with: go install github.com/hakluke/hakoriginfinder@latest"
    )
    default_timeout = 300
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe for origin IPs.

        Optional options:
          * ``input_file``: file of hosts (one per line)
        """
        cmd = [self.binary]
        if options.get("input_file"):
            cmd += ["--hosts", str(options["input_file"])]
        else:
            cmd += ["-h", target]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse hakoriginfinder output lines: ``host [ip] [probability]``.

        Emits one finding per discovered candidate origin IP.
        """
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()

        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _LINE_RE.match(line)
            if not m:
                continue
            host = m.group("host")
            ip = m.group("ip")
            prob = m.group("prob").lower()

            key = f"{host}|{ip}"
            if key in seen:
                continue
            seen.add(key)

            # Determine severity by probability
            prob_rank = _PROB_ORDER.get(prob, 0)
            if prob_rank >= 3:  # definite or likely
                severity = Severity.MEDIUM
            else:
                severity = Severity.INFO

            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=f"http://{ip}",
                name=f"Origin IP candidate: {ip} ({prob})",
                description=(
                    f"hakoriginfinder identified {ip} as a {prob} origin IP for "
                    f"{host}. If confirmed, direct-IP access bypasses the CDN/WAF "
                    "entirely — enabling unrestricted scanning of the real server."
                ),
                severity=severity,
                tags=["recon", "origin-ip", "waf-bypass", "cdn-bypass"],
                remediation=(
                    "Restrict the origin server's firewall to accept traffic only "
                    "from the CDN/WAF IP ranges. Ensure the origin IP is not "
                    "discoverable via DNS history, certificate transparency, or "
                    "side-channel headers."
                ),
                raw={
                    "template-id": "hakoriginfinder-origin",
                    "host": host, "ip": ip, "probability": prob,
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
