"""Nikto adapter — classic web-server misconfiguration scanner.

An independent engine from nuclei/zap: dangerous files, outdated server software,
default/backup files, revealing headers. Noisy (many probes) so it's ``active_only``
and never in the blanket auto-set — the ULTRA fleet runs it against the resolved
origin. Parses Nikto's ``-Format json``.

Nikto: https://github.com/sullo/nikto
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

# Keyword → severity. Nikto's own output has no severity field, so classify by the
# message text: dangerous-file/RCE/injection/traversal/credential hits are HIGH,
# pure informational disclosures (banners, allowed methods, headers) are LOW, and
# everything unclassified stays MEDIUM (the historical flat default).
_HIGH_HINTS = (
    "remote code", "rce", "sql inject", "command inject", "traversal",
    "file upload", "shell", "backdoor", "default account", "default credential",
    "admin password", "/.git", "/.env", "backup", ".htpasswd", "phpmyadmin",
    "arbitrary file", "lfi", "rfi", "xxe", "deserial",
)
_LOW_HINTS = (
    "x-frame-options", "x-content-type", "strict-transport", "content-security",
    "cookie", "allowed http methods", "banner", "retrieved via", "server leaks",
    "etag", "server banner", "uncommon header", "no cgi directories",
)


def _severity_for(msg: str) -> Severity:
    low = msg.lower()
    if any(h in low for h in _HIGH_HINTS):
        return Severity.HIGH
    if any(h in low for h in _LOW_HINTS):
        return Severity.LOW
    return Severity.MEDIUM


class NiktoScanner(BaseScanner):
    """Run Nikto against a URL and report server misconfigurations."""

    name = "nikto"
    category = "dast"
    binary = "nikto"
    install_hint = "Install with: brew install nikto (or apt-get install nikto)."
    default_timeout = 900
    active_only = True  # sends many probes; run only on authorized/active targets
    blanket_runnable = False  # the ultra fleet aims it at the origin

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ``target`` with Nikto, JSON to ``output_path`` (non-interactive)."""
        return [
            self.binary,
            "-host", target,
            "-Format", "json",
            "-output", str(output_path),
            "-nointeractive",
            "-ask", "no",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Nikto JSON: one finding per reported vulnerability."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        hosts = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        for host_obj in hosts:
            if not isinstance(host_obj, dict):
                continue
            host = str(host_obj.get("host") or host_obj.get("ip") or target)
            for v in host_obj.get("vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                msg = str(v.get("msg") or v.get("message") or "").strip()
                url = str(v.get("url") or "").strip()
                method = str(v.get("method") or "GET").strip()
                vid = str(v.get("id") or "nikto")
                findings.append(Finding(
                    scanner=self.name, category=self.category,
                    target=host, host=host, endpoint=url or host,
                    name=f"Nikto: {msg[:110]}" if msg else f"Nikto finding {vid}",
                    description=(f"Nikto flagged {method} {url}: {msg}" if url
                                else f"Nikto: {msg}"),
                    severity=_severity_for(msg),
                    tags=["dast", "nikto", "misconfiguration", f"nikto-{vid}"],
                    remediation="Review the flagged path/header; remove or restrict it.",
                    raw={"template-id": f"nikto-{vid}", "id": vid, "method": method,
                         "url": url, "msg": msg},
                    oracle_type=OracleType.CONTENT,
                ))
        return findings
