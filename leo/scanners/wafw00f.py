"""wafw00f adapter — WAF fingerprint via EnableSecurity wafw00f.

Complements the in-process ``wafdetect.py`` (fast deterministic sigs, ~15 vendors)
with the wafw00f binary's wider signature corpus (~140 vendors incl. obscure
Russian / regional stacks: Qrator, NGENIX, ServicePipe, RUVDS). Emits both a
Finding for job persistence and a ``bypass_strategy`` label that the bypass_403
consumer can use to prioritise its variant pool.

Homepage: https://github.com/EnableSecurity/wafw00f
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


# Map wafw00f-reported firewall names (or manufacturer substrings) to a coarse
# bypass strategy. Consumed by ``bypass_403`` to reorder its variant pool for
# the WAF at hand (e.g. Cloudflare = origin-IP hunt priority; Qrator = IP
# rotation mandatory; ModSecurity = encoding bypass first).
_BYPASS_STRATEGY_MAP: dict[str, str] = {
    "cloudflare":       "origin-hunt",
    "akamai":           "cname-origin",
    "aws":              "case-unicode",
    "amazon":           "case-unicode",
    "imperva":          "encoding-bypass",
    "incapsula":        "encoding-bypass",
    "modsecurity":      "encoding-bypass",
    "f5":               "chunked-te",
    "big-ip":           "chunked-te",
    "citrix":           "chunked-te",
    "qrator":           "rotate-ip-adaptive",
    "ngenix":           "host-header-direct-ip",
    "servicepipe":      "host-header-direct-ip",
    "ruvds":            "rotate-ip-adaptive",
    "azure":            "case-unicode",
    "google":           "case-unicode",
    "sucuri":           "encoding-bypass",
    "fastly":           "origin-hunt",
    "wordfence":        "wp-plugin-focus",
    "barracuda":        "chunked-te",
    "fortinet":         "case-unicode",
}


def waf_to_bypass_strategy(firewall: str, manufacturer: str = "") -> str:
    """Return the bypass strategy label for a wafw00f-reported firewall.

    Falls back to ``"generic-headers"`` when no vendor keyword matches — a full
    variant sweep is safer than a specialised approach for an unknown WAF.
    """
    haystack = f"{firewall} {manufacturer}".lower()
    for keyword, strategy in _BYPASS_STRATEGY_MAP.items():
        if keyword in haystack:
            return strategy
    return "generic-headers"


class Wafw00fScanner(BaseScanner):
    """WAF fingerprint via ``wafw00f -a -o <json>``."""

    name = "wafw00f"
    category = "recon"
    binary = "wafw00f"
    install_hint = "Install with: pip install wafw00f"
    default_timeout = 120
    # Not blanket — the in-process ``wafdetect`` already runs on every job for
    # its cheap sig set. wafw00f is fired explicitly from ``wafw00f_detect`` /
    # Phase 0 of ``full_scan`` when the operator wants the wider corpus.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Full detection sweep (``-a``) with JSON output.

        Options:
          * ``timeout``: per-request HTTP timeout (default 8s).
        """
        cmd = [
            self.binary,
            "-a",             # test against ALL known WAF signatures
            "-o", str(output_path),
            "-f", "json",     # machine-readable output
            "--no-colors",
        ]
        req_timeout = int(options.get("timeout", 8))
        cmd += ["-t", str(req_timeout)]
        cmd.append(target)
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse the JSON output. Emits one Finding per detected WAF.

        Format (wafw00f 2.x):
          [
            {"url": "...", "detected": true, "firewall": "Cloudflare (Cloudflare Inc.)",
             "manufacturer": "Cloudflare Inc.", "trigger_url": "..."}
          ]
        """
        try:
            data = json.loads(raw) if raw else []
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []

        findings: list[Finding] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            if not item.get("detected"):
                continue
            firewall = str(item.get("firewall") or "").strip()
            manufacturer = str(item.get("manufacturer") or "").strip()
            if not firewall:
                continue
            strategy = waf_to_bypass_strategy(firewall, manufacturer)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=target,
                name=f"WAF detected: {firewall}",
                description=(
                    f"wafw00f fingerprinted '{firewall}' "
                    f"(manufacturer: {manufacturer or 'unknown'}) on {target}. "
                    f"Recommended bypass strategy: '{strategy}'. Use this signal to "
                    "reorder bypass_403 variant pools and target origin-IP / no-WAF "
                    "mirrors instead of hammering the fronted apex."
                ),
                severity=Severity.INFO,
                tags=["recon", "waf-fingerprint", strategy],
                remediation=(
                    "This is intelligence, not a vulnerability. Confirm the WAF is "
                    "the expected vendor + verify the fronted origin cannot be "
                    "reached directly (no leaked bare-IP surface)."
                ),
                raw={
                    "template-id": "wafw00f-detected",
                    "firewall": firewall,
                    "manufacturer": manufacturer,
                    "bypass_strategy": strategy,
                    "trigger_url": item.get("trigger_url"),
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
